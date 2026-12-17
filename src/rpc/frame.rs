//! Bounded incremental framing for the Unix-socket RPC and runner channels.
//!
//! A frame is a four-byte big-endian length followed by that many bytes. The
//! reader validates the header before it allocates a body, never buffers more
//! than one maximum-sized frame, and reads at most [`READ_BUDGET`] bytes per
//! call so one peer cannot starve the supervision loop's other connections.
//! It reads exactly to the current frame's end: trailing pipelined frames stay
//! in the socket for the next poll instead of being buffered unseen.
//!
//! The body buffer can contain plaintext credentials. `finish_frame` and `Drop`
//! overwrite those owned bytes with [`crate::sys::zeroize_volatile`] before the
//! allocation is reused or released. See that function for the limits of the
//! erasure guarantee.

use crate::sys;

/// Maximum number of bytes one `read_available` call reads from the socket.
pub(crate) const READ_BUDGET: usize = 16 * 1024;

#[derive(Debug)]
pub(crate) enum FrameRead {
    /// A complete frame is available through [`FrameReader::body`].
    Complete,
    /// The header or body is incomplete; the caller polls again.
    NeedMore,
    /// The header named a body larger than this reader's limit.
    Oversized(usize),
    /// The peer closed the connection (at a frame boundary or mid-frame).
    Eof,
    /// The socket read failed; the caller closes the connection.
    Error,
}

/// Incrementally reads frames bounded by `max_body` from a non-blocking socket.
pub(crate) struct FrameReader {
    max_body: usize,
    header: [u8; 4],
    header_len: usize,
    body_len: Option<usize>,
    received: usize,
    /// After a frame is finished this keeps the previous length, with every
    /// byte zeroed, so a smaller next frame cannot expose stale plaintext.
    body: Vec<u8>,
}

impl FrameReader {
    pub(crate) fn new(max_body: usize) -> Self {
        Self {
            max_body,
            header: [0; 4],
            header_len: 0,
            body_len: None,
            received: 0,
            body: Vec::new(),
        }
    }

    /// Reads at most [`READ_BUDGET`] bytes from `fd` and advances the framing
    /// state. The descriptor must be non-blocking.
    pub(crate) fn read_available(&mut self, fd: i32) -> FrameRead {
        let mut budget = READ_BUDGET;
        loop {
            if self.header_len < 4 {
                if budget == 0 {
                    return FrameRead::NeedMore;
                }
                let want = (4 - self.header_len).min(budget);
                let end = self.header_len + want;
                match sys::read_fd(fd, &mut self.header[self.header_len..end]) {
                    Ok(0) => return FrameRead::Eof,
                    Ok(count) => {
                        self.header_len += count;
                        budget -= count;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        return FrameRead::NeedMore
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return FrameRead::Error,
                }
                if self.header_len < 4 {
                    continue;
                }
                let length = super::wire::frame_length(self.header);
                if length > self.max_body {
                    return FrameRead::Oversized(length);
                }
                if length < self.body.len() {
                    self.body.truncate(length);
                } else if length > self.body.len() {
                    self.body.reserve_exact(length - self.body.len());
                    self.body.resize(length, 0);
                }
                self.body_len = Some(length);
                if length == 0 {
                    return FrameRead::Complete;
                }
                continue;
            }
            let length = self.body_len.expect("the header sets the body length");
            if self.received == length {
                return FrameRead::Complete;
            }
            if budget == 0 {
                return FrameRead::NeedMore;
            }
            let want = (length - self.received).min(budget);
            let end = self.received + want;
            match sys::read_fd(fd, &mut self.body[self.received..end]) {
                Ok(0) => return FrameRead::Eof,
                Ok(count) => {
                    self.received += count;
                    budget -= count;
                    if self.received == length {
                        return FrameRead::Complete;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    return FrameRead::NeedMore
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return FrameRead::Error,
            }
        }
    }

    /// The complete frame body after [`FrameRead::Complete`].
    pub(crate) fn body(&self) -> &[u8] {
        &self.body[..self.received]
    }

    /// Scrubs the finished frame's bytes and resets the reader for the next
    /// frame. Call after decoding the body, on both success and decode errors.
    pub(crate) fn finish_frame(&mut self) {
        self.scrub();
        self.header = [0; 4];
        self.header_len = 0;
        self.body_len = None;
        self.received = 0;
    }

    fn scrub(&mut self) {
        sys::zeroize_volatile(&mut self.header);
        sys::zeroize_volatile(&mut self.body);
    }
}

impl Drop for FrameReader {
    fn drop(&mut self) {
        self.scrub();
    }
}

#[cfg(test)]
mod tests;
