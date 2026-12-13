use super::auth::PeerCred;
use super::wire::{
    decode_request, encode_frame, frame_length, unavailable_snapshot, write_all_deadline, Handled,
    RpcEvent, RpcRequest, RpcResponse, Topic, MAX_PENDING_CONNECTIONS, MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES, MAX_SUBSCRIBERS, SERVER_READ_TIMEOUT, SERVER_WRITE_TIMEOUT, SOCKET_FILE,
};
use crate::error::Refusal;
use crate::sys;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::path::PathBuf;
use std::time::Instant;

struct Pending {
    fd: i32,
    buffer: Vec<u8>,
    deadline: Instant,
    cred: PeerCred,
}

/// One long-lived snapshot subscriber. It owns at most one in-flight write
/// buffer (`out`/`offset`) plus one coalesced latest frame per topic, so a slow
/// reader costs a fixed amount of memory and never blocks the poll loop.
struct Subscriber {
    fd: i32,
    cred: PeerCred,
    topics: Vec<Topic>,
    /// The frame currently being written; `offset` is how much of it is out.
    out: Vec<u8>,
    offset: usize,
    /// Latest frame per topic, replaced while a write is in flight.
    queued: Vec<(Topic, Vec<u8>)>,
    /// When the current frame first could not be written; `None` while idle.
    stalled_since: Option<Instant>,
}

impl Subscriber {
    fn idle(&self) -> bool {
        self.offset >= self.out.len() && self.queued.is_empty()
    }

    /// Attempts to write without blocking. Returns `false` when the peer is
    /// gone and the subscriber must be dropped.
    fn flush(&mut self, now: Instant) -> bool {
        loop {
            if self.offset >= self.out.len() && !self.queued.is_empty() {
                let (_, frame) = self.queued.remove(0);
                self.out = frame;
                self.offset = 0;
            }
            if self.offset >= self.out.len() {
                self.out.clear();
                self.offset = 0;
                self.stalled_since = None;
                return true;
            }
            match sys::write_fd(self.fd, &self.out[self.offset..]) {
                Ok(0) => return false,
                Ok(count) => {
                    self.offset += count;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if self.stalled_since.is_none() {
                        self.stalled_since = Some(now);
                    }
                    return true;
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
    }

    /// Queues one frame: idle subscribers start writing at once, a busy one
    /// keeps only the newest frame of that topic.
    fn push(&mut self, topic: Topic, frame: Vec<u8>, now: Instant) -> bool {
        if self.idle() {
            self.out = frame;
            self.offset = 0;
            return self.flush(now);
        }
        self.queued.retain(|(queued, _)| *queued != topic);
        self.queued.push((topic, frame));
        true
    }

    fn stalled(&self, now: Instant) -> bool {
        match self.stalled_since {
            Some(since) => now.saturating_duration_since(since) >= SERVER_WRITE_TIMEOUT,
            None => false,
        }
    }
}

/// The listener, its bounded pending-connection set and its bounded set of
/// long-lived snapshot subscribers.
pub struct RpcServer {
    listener: i32,
    path: PathBuf,
    pending: Vec<Pending>,
    subscribers: Vec<Subscriber>,
    snapshot: Box<dyn Fn(Topic) -> serde_json::Value>,
}

impl Drop for RpcServer {
    fn drop(&mut self) {
        for connection in &self.pending {
            sys::close(connection.fd);
        }
        for subscriber in &self.subscribers {
            sys::close(subscriber.fd);
        }
        if self.listener >= 0 {
            sys::close(self.listener);
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Which poll slots this iteration added for the RPC surface.
pub struct Slots {
    pub listener: Option<usize>,
    /// `(client fd, poll index)` pairs, stable across pending removals.
    pub connections: Vec<(i32, usize)>,
    /// `(subscriber fd, poll index)` pairs, stable across removals.
    pub subscribers: Vec<(i32, usize)>,
}

impl RpcServer {
    /// Binds `R/nitropied.sock`. A leftover socket inode is unlinked; any other
    /// existing file at the path is a refusal, never removed.
    pub fn bind(session_root: &Path, owner: (u32, u32)) -> Result<Self, Refusal> {
        let path = session_root.join(SOCKET_FILE);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.file_type().is_socket() {
                    return Err(Refusal(format!(
                        "the daemon socket path exists but is not a socket: {}",
                        path.display()
                    )));
                }
                sys::unlink(&path).map_err(|err| {
                    Refusal(format!("cannot remove the stale daemon socket: {err}"))
                })?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(Refusal(format!(
                    "cannot inspect the daemon socket path: {err}"
                )))
            }
        }
        let listener = sys::listen_unix(&path, 0o660, owner.0, owner.1)
            .map_err(|err| Refusal(format!("cannot bind the daemon socket: {err}")))?;
        Ok(Self {
            listener,
            path,
            pending: Vec::new(),
            subscribers: Vec::new(),
            snapshot: Box::new(unavailable_snapshot),
        })
    }

    /// Installs the snapshot source the subscribe reply and every push read.
    pub fn set_snapshot_source<F>(&mut self, source: F)
    where
        F: Fn(Topic) -> serde_json::Value + 'static,
    {
        self.snapshot = Box::new(source);
    }

    pub fn subscriber_count(&self) -> usize {
        self.subscribers.len()
    }

    /// Test-only view of one subscriber's backlog: bytes not yet written and
    /// the number of coalesced frames waiting behind them.
    #[cfg(test)]
    pub fn subscriber_backlog(&self, index: usize) -> Option<(usize, usize)> {
        self.subscribers.get(index).map(|subscriber| {
            (
                subscriber.out.len() - subscriber.offset,
                subscriber.queued.len(),
            )
        })
    }

    /// Queues one `nitropie.rpc-event` frame to every subscriber of `topic`.
    /// A subscriber that cannot take the frame yet keeps only the newest one
    /// for that topic; nothing here blocks the supervision loop.
    pub fn broadcast(&mut self, topic: Topic, snapshot: &serde_json::Value, now: Instant) {
        let body = match serde_json::to_vec(&RpcEvent::new(topic, snapshot.clone())) {
            Ok(body) => body,
            Err(_) => return,
        };
        // The wire cap is the same for every frame the daemon writes.
        if body.len() > MAX_RESPONSE_BYTES {
            return;
        }
        let frame = encode_frame(&body);
        let mut index = 0;
        while index < self.subscribers.len() {
            let keep = if self.subscribers[index].topics.contains(&topic) {
                self.subscribers[index].push(topic, frame.clone(), now)
            } else {
                true
            };
            if keep {
                index += 1;
            } else {
                self.close_subscriber_at(index);
            }
        }
    }

    /// Drops every subscriber whose peer is `pid`. Called when the supervised
    /// child exits, so a dead frontend cannot leave a queued stream behind.
    pub fn close_subscribers_for_pid(&mut self, pid: i32) {
        for index in (0..self.subscribers.len()).rev() {
            if self.subscribers[index].cred.pid == pid {
                self.close_subscriber_at(index);
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Appends the listener and every pending connection to `fds`.
    pub fn append_poll(&self, fds: &mut Vec<libc::pollfd>) -> Slots {
        fds.push(libc::pollfd {
            fd: self.listener,
            events: libc::POLLIN,
            revents: 0,
        });
        let listener = Some(fds.len() - 1);
        let mut connections = Vec::with_capacity(self.pending.len());
        for connection in &self.pending {
            fds.push(libc::pollfd {
                fd: connection.fd,
                events: libc::POLLIN,
                revents: 0,
            });
            connections.push((connection.fd, fds.len() - 1));
        }
        let mut subscribers = Vec::with_capacity(self.subscribers.len());
        for subscriber in &self.subscribers {
            // POLLIN is only watched for EOF: a subscriber has nothing to say,
            // but the kernel reports a closed peer there. POLLOUT is requested
            // only while a frame is pending: an idle Unix socket is always
            // writable, and asking for it would spin the supervision loop.
            let events = if subscriber.idle() {
                libc::POLLIN
            } else {
                libc::POLLIN | libc::POLLOUT
            };
            fds.push(libc::pollfd {
                fd: subscriber.fd,
                events,
                revents: 0,
            });
            subscribers.push((subscriber.fd, fds.len() - 1));
        }
        Slots {
            listener,
            connections,
            subscribers,
        }
    }

    /// Drives accept, reads, replies and subscriber writes. The handler runs on
    /// the supervision thread only for a complete request, so the device write
    /// is serialized with profile switching.
    pub fn service<F>(&mut self, fds: &[libc::pollfd], slots: &Slots, now: Instant, handler: &mut F)
    where
        F: FnMut(&PeerCred, &RpcRequest) -> Handled,
    {
        if let Some(slot) = slots.listener {
            if fds[slot].revents & libc::POLLIN != 0 {
                self.accept_ready(now);
            }
        }
        let subscriber_events: Vec<(i32, i16)> = slots
            .subscribers
            .iter()
            .map(|(fd, fd_index)| (*fd, fds[*fd_index].revents))
            .collect();
        for (fd, flags) in subscriber_events {
            self.service_subscriber(fd, flags, now);
        }
        let revents: Vec<(i32, i16)> = slots
            .connections
            .iter()
            .map(|(fd, fd_index)| (*fd, fds[*fd_index].revents))
            .collect();
        for (fd, flags) in revents {
            if flags & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                self.read_connection(fd, now, handler);
            }
        }
        self.expire(now);
        self.expire_subscribers(now);
    }

    fn service_subscriber(&mut self, fd: i32, flags: i16, now: Instant) {
        let Some(index) = self.subscribers.iter().position(|entry| entry.fd == fd) else {
            return;
        };
        if flags & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            self.close_subscriber_at(index);
            return;
        }
        if flags & libc::POLLIN != 0 {
            let mut scratch = [0u8; 512];
            loop {
                match sys::read_fd(fd, &mut scratch) {
                    Ok(0) => {
                        self.close_subscriber_at(index);
                        return;
                    }
                    // A subscriber sends nothing; anything it does send is ignored.
                    Ok(_) => continue,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        self.close_subscriber_at(index);
                        return;
                    }
                }
            }
        }
        if flags & libc::POLLOUT != 0 && !self.subscribers[index].flush(now) {
            self.close_subscriber_at(index);
        }
    }

    fn accept_ready(&mut self, now: Instant) {
        loop {
            match sys::accept_unix(self.listener) {
                Ok(fd) => {
                    let cred = match sys::peer_cred(fd) {
                        Ok((uid, gid, pid)) => PeerCred { uid, gid, pid },
                        Err(_) => {
                            sys::close(fd);
                            continue;
                        }
                    };
                    if self.pending.len() >= MAX_PENDING_CONNECTIONS {
                        sys::close(fd);
                        continue;
                    }
                    self.pending.push(Pending {
                        fd,
                        buffer: Vec::new(),
                        deadline: now + SERVER_READ_TIMEOUT,
                        cred,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return,
                Err(_) => return,
            }
        }
    }

    fn read_connection<F>(&mut self, fd: i32, now: Instant, handler: &mut F)
    where
        F: FnMut(&PeerCred, &RpcRequest) -> Handled,
    {
        let Some(index) = self.pending.iter().position(|entry| entry.fd == fd) else {
            return;
        };
        let mut chunk = [0u8; 8192];
        loop {
            match sys::read_fd(fd, &mut chunk) {
                Ok(0) => {
                    self.close_at(index);
                    return;
                }
                Ok(count) => {
                    self.pending[index]
                        .buffer
                        .extend_from_slice(&chunk[..count]);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.close_at(index);
                    return;
                }
            }
        }
        let buffer = &self.pending[index].buffer;
        if buffer.len() < 4 {
            return;
        }
        let length = frame_length([buffer[0], buffer[1], buffer[2], buffer[3]]);
        if length > MAX_REQUEST_BYTES {
            let response =
                RpcResponse::refused("", format!("rpc request exceeds {MAX_REQUEST_BYTES} bytes"));
            self.reply(index, &response, now);
            return;
        }
        if buffer.len() < 4 + length {
            return;
        }
        let body = buffer[4..4 + length].to_vec();
        let request = match decode_request(&body) {
            Ok(request) => request,
            Err(err) => {
                let response = RpcResponse::refused("", err.0);
                self.reply(index, &response, now);
                return;
            }
        };
        let cred = self.pending[index].cred;
        match handler(&cred, &request) {
            Handled::Reply(response) => self.reply(index, &response, now),
            Handled::Subscribed { response, topics } => {
                if self.subscribers.len() >= MAX_SUBSCRIBERS {
                    let refused = RpcResponse::refused(
                        &response.request_id,
                        format!("the daemon already has {MAX_SUBSCRIBERS} snapshot subscribers"),
                    );
                    self.reply(index, &refused, now);
                    return;
                }
                self.subscribe(index, &response, topics, now);
            }
        }
    }

    /// Queues the subscribe reply and promotes the connection to a long-lived
    /// subscriber. The reply is written non-blockingly; whatever the socket
    /// cannot take yet stays as the subscriber's single in-flight buffer.
    fn subscribe(
        &mut self,
        index: usize,
        response: &RpcResponse,
        topics: Vec<Topic>,
        now: Instant,
    ) {
        let body = match serde_json::to_vec(response) {
            Ok(body) => body,
            Err(_) => {
                self.close_at(index);
                return;
            }
        };
        if body.len() > MAX_RESPONSE_BYTES {
            self.close_at(index);
            return;
        }
        let pending = self.pending.remove(index);
        let mut subscriber = Subscriber {
            fd: pending.fd,
            cred: pending.cred,
            topics,
            out: encode_frame(&body),
            offset: 0,
            queued: Vec::new(),
            stalled_since: None,
        };
        if subscriber.flush(now) {
            self.subscribers.push(subscriber);
        } else {
            sys::close(subscriber.fd);
        }
    }

    fn reply(&mut self, index: usize, response: &RpcResponse, now: Instant) {
        let body = match serde_json::to_vec(response) {
            Ok(body) => body,
            Err(_) => {
                self.close_at(index);
                return;
            }
        };
        if body.len() > MAX_RESPONSE_BYTES {
            self.close_at(index);
            return;
        }
        let frame = encode_frame(&body);
        let fd = self.pending[index].fd;
        let deadline = now + SERVER_WRITE_TIMEOUT;
        let _ = write_all_deadline(fd, &frame, deadline);
        self.close_at(index);
    }

    fn close_at(&mut self, index: usize) {
        let connection = self.pending.remove(index);
        sys::close(connection.fd);
    }

    fn close_subscriber_at(&mut self, index: usize) {
        let subscriber = self.subscribers.remove(index);
        sys::close(subscriber.fd);
    }

    fn expire_subscribers(&mut self, now: Instant) {
        for index in (0..self.subscribers.len()).rev() {
            if self.subscribers[index].stalled(now) {
                self.close_subscriber_at(index);
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        // Walk down so a removal never shifts an index that is still ahead.
        for index in (0..self.pending.len()).rev() {
            if now >= self.pending[index].deadline {
                self.close_at(index);
            }
        }
    }
}

#[cfg(test)]
mod tests;
