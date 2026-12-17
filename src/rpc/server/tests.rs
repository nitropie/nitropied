#[cfg(target_os = "linux")]
use crate::rpc::auth::{requested_topics, PeerCred};
#[cfg(target_os = "linux")]
use crate::rpc::server::{RpcServer, Slots};
#[cfg(target_os = "linux")]
use crate::rpc::tests::{request, subscribe_request};
#[cfg(target_os = "linux")]
use crate::rpc::wire::{
    encode_frame, frame_length, Handled, RpcRequest, RpcResponse, Status, Topic,
    MAX_PENDING_CONNECTIONS, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, MAX_SUBSCRIBERS,
    SERVER_READ_TIMEOUT, SERVER_WRITE_TIMEOUT,
};
#[cfg(target_os = "linux")]
use crate::sys;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
#[test]
fn the_server_enforces_the_request_cap_and_serves_a_reply() {
    use std::io::Read;

    let root = std::env::temp_dir().join(format!(
        "nitropied-rpc-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("root");
    let mut server =
        RpcServer::bind(&root, (crate::sys::geteuid(), crate::sys::getegid())).expect("bind");

    // A valid framed request is answered by the handler.
    let mut client = std::os::unix::net::UnixStream::connect(server.path()).expect("connect");
    let request = request("profile-list");
    let body = serde_json::to_vec(&request).expect("encode");
    use std::io::Write;
    client.write_all(&encode_frame(&body)).expect("write");
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");

    // Wait for the request to arrive, then service it. The slots are
    // rebuilt every iteration because an accept adds a connection.
    let mut served = false;
    for _ in 0..100 {
        let mut fds = Vec::new();
        let slots = server.append_poll(&mut fds);
        let mut wait = fds.clone();
        for entry in &mut wait {
            entry.revents = 0;
        }
        sys::poll(&mut wait, 50).expect("poll");
        server.service(&wait, &slots, Instant::now(), &mut |_cred, _req| {
            served = true;
            Handled::Reply(RpcResponse::ok(
                "0123456789abcdef0123456789abcdef",
                serde_json::json!({"profiles": []}),
            ))
        });
        if served {
            break;
        }
    }
    assert!(served, "the daemon never served the valid request");
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).expect("read reply");
    assert!(reply.len() > 4);
    let length = frame_length([reply[0], reply[1], reply[2], reply[3]]);
    let response: RpcResponse = serde_json::from_slice(&reply[4..4 + length]).expect("response");
    assert_eq!(response.status, Status::Ok);

    // An oversized length header is refused and the connection is dropped.
    let mut oversized = std::os::unix::net::UnixStream::connect(server.path()).expect("connect");
    oversized
        .write_all(&((MAX_REQUEST_BYTES as u32) + 1).to_be_bytes())
        .expect("write header");
    for _ in 0..20 {
        let mut fds = Vec::new();
        let slots = server.append_poll(&mut fds);
        let mut wait = fds.clone();
        for entry in &mut wait {
            entry.revents = 0;
        }
        sys::poll(&mut wait, 50).expect("poll");
        server.service(&wait, &slots, Instant::now(), &mut |_cred, _req| {
            panic!("no handler for an oversized request")
        });
        if server.pending() == 0 {
            break;
        }
    }
    let mut reply = Vec::new();
    let _ = oversized.read_to_end(&mut reply);
    assert!(!reply.is_empty(), "an oversized request must get a refusal");
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn the_pending_set_is_bounded_under_a_connection_flood() {
    let root = std::env::temp_dir().join(format!(
        "nitropied-rpc-flood-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("root");
    let mut server =
        RpcServer::bind(&root, (crate::sys::geteuid(), crate::sys::getegid())).expect("bind");
    // More clients than the pending cap; none sends a request.
    let mut clients = Vec::new();
    for _ in 0..MAX_PENDING_CONNECTIONS + 8 {
        clients.push(std::os::unix::net::UnixStream::connect(server.path()).expect("connect"));
    }
    let mut fds = Vec::new();
    let slots = server.append_poll(&mut fds);
    let mut wait = fds.clone();
    for entry in &mut wait {
        entry.revents = 0;
    }
    sys::poll(&mut wait, 50).expect("poll");
    server.service(&wait, &slots, Instant::now(), &mut |_cred, _req| {
        panic!("no client sent a request")
    });
    assert_eq!(server.pending(), MAX_PENDING_CONNECTIONS);
    drop(clients);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn a_stalled_client_is_expired_without_blocking() {
    let root = std::env::temp_dir().join(format!(
        "nitropied-rpc-stall-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("root");
    let mut server =
        RpcServer::bind(&root, (crate::sys::geteuid(), crate::sys::getegid())).expect("bind");
    let _stalled = std::os::unix::net::UnixStream::connect(server.path()).expect("connect");
    let mut fds = Vec::new();
    let slots = server.append_poll(&mut fds);
    let mut wait = fds.clone();
    for entry in &mut wait {
        entry.revents = 0;
    }
    sys::poll(&mut wait, 50).expect("poll");
    server.service(&wait, &slots, Instant::now(), &mut |_cred, _req| {
        panic!("no request was sent")
    });
    assert_eq!(server.pending(), 1);
    // Force the deadline to pass without sleeping in the test.
    server.service(
        &[],
        &Slots {
            listener: None,
            connections: Vec::new(),
            subscribers: Vec::new(),
        },
        Instant::now() + SERVER_READ_TIMEOUT + Duration::from_millis(1),
        &mut |_cred, _req| Handled::Reply(RpcResponse::refused("", "unreachable".to_string())),
    );
    assert_eq!(server.pending(), 0);
    let _ = std::fs::remove_dir_all(&root);
}

// ------------------------------------------------------------ subscription

#[cfg(target_os = "linux")]
fn socket_server(label: &str) -> (std::path::PathBuf, RpcServer) {
    let root = std::env::temp_dir().join(format!(
        "nitropied-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("root");
    let server =
        RpcServer::bind(&root, (crate::sys::geteuid(), crate::sys::getegid())).expect("bind");
    (root, server)
}

#[cfg(target_os = "linux")]
fn socket_client(server: &RpcServer) -> std::os::unix::net::UnixStream {
    let client = std::os::unix::net::UnixStream::connect(server.path()).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    client
}

/// Runs one poll+service iteration with the subscription handler.
#[cfg(target_os = "linux")]
fn serve_once(server: &mut RpcServer, now: Instant) {
    let mut fds = Vec::new();
    let slots = server.append_poll(&mut fds);
    let mut wait = fds.clone();
    for entry in &mut wait {
        entry.revents = 0;
    }
    let _ = crate::sys::poll(&mut wait, 20);
    server.service(&wait, &slots, now, &mut |cred, request| {
        subscribe_handler(cred, request)
    });
}

#[cfg(target_os = "linux")]
fn subscribe_handler(_cred: &PeerCred, request: &RpcRequest) -> Handled {
    let topics = requested_topics(request).unwrap_or_default();
    let subscribed: Vec<&str> = topics.iter().map(|topic| topic.name()).collect();
    let snapshots: serde_json::Map<String, serde_json::Value> = topics
        .iter()
        .map(|topic| {
            (
                topic.name().to_string(),
                serde_json::json!({"available": true, "sequence": 1}),
            )
        })
        .collect();
    Handled::Subscribed {
        response: RpcResponse::ok(
            &request.request_id,
            serde_json::json!({"subscribed": subscribed, "snapshots": snapshots}),
        ),
        topics,
    }
}

#[cfg(target_os = "linux")]
fn read_frame(stream: &mut std::os::unix::net::UnixStream) -> Vec<u8> {
    use std::io::Read;
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).expect("frame header");
    let length = frame_length(header);
    assert!(
        length <= MAX_RESPONSE_BYTES + 4096,
        "frame of {length} bytes"
    );
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).expect("frame body");
    body
}

#[cfg(target_os = "linux")]
fn subscribe_client(
    server: &mut RpcServer,
    client: &mut std::os::unix::net::UnixStream,
    now: Instant,
) {
    use std::io::Write;
    let body = serde_json::to_vec(&subscribe_request(&["bluetooth"])).expect("encode");
    client.write_all(&encode_frame(&body)).expect("write");
    let before = server.subscriber_count();
    for _ in 0..300 {
        serve_once(server, now);
        if server.subscriber_count() > before {
            return;
        }
    }
    panic!("the subscribe was never served");
}

#[cfg(target_os = "linux")]
#[test]
fn a_subscriber_gets_its_snapshot_and_then_event_frames() {
    let (root, mut server) = socket_server("sub");
    let now = Instant::now();
    let mut client = socket_client(&server);
    subscribe_client(&mut server, &mut client, now);

    let response: RpcResponse = serde_json::from_slice(&read_frame(&mut client)).expect("response");
    assert_eq!(response.status, Status::Ok);
    let result = response.result.expect("result");
    assert_eq!(result["subscribed"], serde_json::json!(["bluetooth"]));
    assert_eq!(
        result["snapshots"]["bluetooth"]["available"],
        serde_json::json!(true)
    );

    server.broadcast(
        Topic::Bluetooth,
        &serde_json::json!({"available": true, "sequence": 2}),
        now,
    );
    let event: serde_json::Value = serde_json::from_slice(&read_frame(&mut client)).expect("event");
    assert_eq!(event["schema"], serde_json::json!("nitropie.rpc-event"));
    assert_eq!(event["version"], serde_json::json!(1));
    assert_eq!(event["topic"], serde_json::json!("bluetooth"));
    assert_eq!(event["snapshot"]["sequence"], serde_json::json!(2));

    drop(client);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
fn stalled_subscriber(
    label: &str,
    sequence: u64,
) -> (
    std::path::PathBuf,
    RpcServer,
    std::os::unix::net::UnixStream,
    Instant,
) {
    use std::os::unix::io::AsRawFd;
    let (root, mut server) = socket_server(label);
    let now = Instant::now();
    let mut client = socket_client(&server);
    // A small receive buffer makes the backpressure window deterministic.
    crate::sys::set_socket_buffer(client.as_raw_fd(), Some(4096), None).expect("rcvbuf");
    subscribe_client(&mut server, &mut client, now);
    let _ = read_frame(&mut client);
    let payload = serde_json::json!({
        "available": true,
        "sequence": sequence,
        // Large enough to fill a 4 KiB receive buffer, under the 1 MiB wire cap.
        "blob": "x".repeat(512 * 1024),
    });
    server.broadcast(Topic::Bluetooth, &payload, now);
    (root, server, client, now)
}

#[cfg(target_os = "linux")]
#[test]
fn coalesce_latest_keeps_one_frame_per_topic_under_backpressure() {
    let (root, mut server, mut client, stalled_at) = stalled_subscriber("coalesce", 1);
    assert_eq!(server.subscriber_count(), 1);
    // The first frame is stuck mid-write; the rest must coalesce into one.
    let backlog = server.subscriber_backlog(0).expect("subscriber");
    assert!(backlog.0 > 0, "the first frame must still be in flight");
    assert_eq!(backlog.1, 0);
    for sequence in 2..=5 {
        server.broadcast(
            Topic::Bluetooth,
            &serde_json::json!({"available": true, "sequence": sequence}),
            stalled_at,
        );
    }
    let backlog = server.subscriber_backlog(0).expect("subscriber");
    assert!(backlog.0 > 0, "the first frame is still in flight");
    assert_eq!(backlog.1, 1, "exactly one coalesced frame is queued");

    // Draining unblocks the socket; the client sees the in-flight frame and
    // the newest one, never the superseded ones. A reader thread consumes
    // the socket while this thread drives the non-blocking writes.
    let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done = finished.clone();
    let reader = std::thread::spawn(move || {
        let mut sequences = Vec::new();
        for _ in 0..2 {
            let event: serde_json::Value =
                serde_json::from_slice(&read_frame(&mut client)).expect("event");
            sequences.push(event["snapshot"]["sequence"].as_u64().expect("sequence"));
        }
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        sequences
    });
    for _ in 0..10_000 {
        if finished.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        serve_once(&mut server, stalled_at);
    }
    assert!(
        finished.load(std::sync::atomic::Ordering::SeqCst),
        "the subscriber never received both frames"
    );
    let sequences = reader.join().expect("reader thread");
    assert_eq!(sequences, vec![1, 5], "intermediate frames are dropped");
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn a_stalled_subscriber_is_evicted_at_the_write_timeout() {
    let (root, mut server, client, stalled_at) = stalled_subscriber("stalled", 1);
    assert_eq!(server.subscriber_count(), 1);
    let empty = Slots {
        listener: None,
        connections: Vec::new(),
        subscribers: Vec::new(),
    };
    // Just under the deadline: still connected.
    server.service(
        &[],
        &empty,
        stalled_at + SERVER_WRITE_TIMEOUT - Duration::from_millis(1),
        &mut |_cred, _req| Handled::Reply(RpcResponse::refused("", String::new())),
    );
    assert_eq!(server.subscriber_count(), 1);
    // Past the deadline: evicted without touching any other connection.
    server.service(
        &[],
        &empty,
        stalled_at + SERVER_WRITE_TIMEOUT + Duration::from_millis(1),
        &mut |_cred, _req| Handled::Reply(RpcResponse::refused("", String::new())),
    );
    assert_eq!(server.subscriber_count(), 0);
    drop(client);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn a_closed_subscriber_is_dropped_on_hangup() {
    let (root, mut server) = socket_server("hup");
    let now = Instant::now();
    let mut client = socket_client(&server);
    subscribe_client(&mut server, &mut client, now);
    drop(client);
    for _ in 0..300 {
        serve_once(&mut server, now);
        if server.subscriber_count() == 0 {
            break;
        }
    }
    assert_eq!(server.subscriber_count(), 0);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn child_exit_closes_only_that_child_subscribers() {
    let (root, mut server) = socket_server("pid");
    let now = Instant::now();
    let mut client = socket_client(&server);
    subscribe_client(&mut server, &mut client, now);
    let own_pid = std::process::id() as i32;

    // A different pid leaves the subscriber alone.
    server.close_subscribers_for_pid(own_pid + 1);
    assert_eq!(server.subscriber_count(), 1);
    // The child that owned the connection is gone.
    server.close_subscribers_for_pid(own_pid);
    assert_eq!(server.subscriber_count(), 0);

    drop(client);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn the_subscriber_set_is_bounded() {
    let (root, mut server) = socket_server("cap");
    let now = Instant::now();
    let mut clients = Vec::new();
    for _ in 0..MAX_SUBSCRIBERS {
        let mut client = socket_client(&server);
        subscribe_client(&mut server, &mut client, now);
        clients.push(client);
    }
    assert_eq!(server.subscriber_count(), MAX_SUBSCRIBERS);

    // The next subscribe is answered with a refusal instead of growing the
    // set. The request has to be served before it can be judged.
    let mut extra = socket_client(&server);
    {
        use std::io::Write;
        let body = serde_json::to_vec(&subscribe_request(&["bluetooth"])).expect("encode");
        extra.write_all(&encode_frame(&body)).expect("write");
    }
    for _ in 0..300 {
        serve_once(&mut server, now);
        if server.pending() == 0 {
            break;
        }
    }
    assert_eq!(server.pending(), 0, "the ninth request was never served");
    let response: RpcResponse = serde_json::from_slice(&read_frame(&mut extra)).expect("refusal");
    assert_eq!(response.status, Status::Refused);
    let error = response.error.unwrap_or_default();
    assert!(
        error.contains("snapshot subscribers"),
        "unexpected refusal: {error}"
    );
    assert_eq!(server.subscriber_count(), MAX_SUBSCRIBERS);

    drop(extra);
    drop(clients);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn an_idle_subscriber_does_not_register_pollout() {
    let (root, mut server) = socket_server("idle");
    let now = Instant::now();
    let mut client = socket_client(&server);
    subscribe_client(&mut server, &mut client, now);
    let _ = read_frame(&mut client);
    assert_eq!(server.subscriber_count(), 1);

    // An idle Unix socket is always writable, so requesting POLLOUT here
    // would spin the supervision loop.
    let mut fds = Vec::new();
    let slots = server.append_poll(&mut fds);
    let (_, index) = slots.subscribers[0];
    assert_eq!(
        fds[index].events & libc::POLLOUT,
        0,
        "an idle subscriber must not request POLLOUT"
    );
    let mut wait = fds.clone();
    for entry in &mut wait {
        entry.revents = 0;
    }
    let started = Instant::now();
    let ready = crate::sys::poll(&mut wait, 25).expect("poll");
    assert_eq!(ready, 0, "an idle subscriber must not wake the poll");
    assert!(
        started.elapsed() >= Duration::from_millis(20),
        "poll returned early: {:?}",
        started.elapsed()
    );

    // A pending frame is the only reason to ask for writability.
    let payload = serde_json::json!({
        "available": true,
        "sequence": 1,
        "blob": "x".repeat(512 * 1024),
    });
    server.broadcast(Topic::Bluetooth, &payload, now);
    let mut fds = Vec::new();
    let slots = server.append_poll(&mut fds);
    let (_, index) = slots.subscribers[0];
    assert_ne!(
        fds[index].events & libc::POLLOUT,
        0,
        "a pending frame must request POLLOUT"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
fn pump_with<F>(server: &mut RpcServer, now: Instant, handler: &mut F)
where
    F: FnMut(&PeerCred, &RpcRequest) -> Handled,
{
    let mut fds = Vec::new();
    let slots = server.append_poll(&mut fds);
    let mut wait = fds.clone();
    for entry in &mut wait {
        entry.revents = 0;
    }
    let _ = sys::poll(&mut wait, 50);
    server.service(&wait, &slots, now, handler);
}

#[cfg(target_os = "linux")]
fn framing_server(label: &str) -> (std::path::PathBuf, RpcServer) {
    let root = std::env::temp_dir().join(format!(
        "nitropied-rpc-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("root");
    let server =
        RpcServer::bind(&root, (crate::sys::geteuid(), crate::sys::getegid())).expect("bind");
    (root, server)
}

#[cfg(target_os = "linux")]
#[test]
fn fragmented_maximum_frames_and_trailing_data_are_served_once() {
    use std::io::{Read, Write};

    let (root, mut server) = framing_server("fragment");
    let now = Instant::now();
    let mut client = std::os::unix::net::UnixStream::connect(server.path()).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let mut max_request = request("profile-list");
    max_request.payload.summary = Some(String::new());
    let base = serde_json::to_vec(&max_request).expect("base").len();
    let padding = MAX_REQUEST_BYTES - base;
    max_request.payload.summary = Some("x".repeat(padding));
    let body = serde_json::to_vec(&max_request).expect("body");
    assert_eq!(body.len(), MAX_REQUEST_BYTES);
    let frame = encode_frame(&body);
    let handled = std::cell::Cell::new(0usize);
    let seen_padding = std::cell::Cell::new(None);
    let mut handler = |_cred: &PeerCred, request: &RpcRequest| {
        handled.set(handled.get() + 1);
        seen_padding.set(request.payload.summary.as_ref().map(|value| value.len()));
        Handled::Reply(RpcResponse::ok(
            &request.request_id,
            serde_json::json!({"ok": true}),
        ))
    };

    client.write_all(&frame[..2]).expect("header part");
    pump_with(&mut server, now, &mut handler);
    pump_with(&mut server, now, &mut handler);
    assert_eq!(handled.get(), 0, "a fragmented header must not be served");
    client.write_all(&frame[2..4]).expect("header rest");
    pump_with(&mut server, now, &mut handler);
    assert_eq!(handled.get(), 0, "an incomplete body must not be served");

    let split = frame.len() - 100;
    let mut cursor = 4;
    while cursor < split {
        let end = (cursor + 4096).min(split);
        client.write_all(&frame[cursor..end]).expect("body chunk");
        cursor = end;
        pump_with(&mut server, now, &mut handler);
        pump_with(&mut server, now, &mut handler);
        assert_eq!(handled.get(), 0, "the maximum frame is not complete yet");
    }
    client.write_all(&frame[cursor..]).expect("body tail");
    let second = serde_json::to_vec(&request("session-status")).expect("second body");
    client
        .write_all(&encode_frame(&second))
        .expect("pipelined trailing frame");
    pump_with(&mut server, now, &mut handler);
    pump_with(&mut server, now, &mut handler);
    assert_eq!(
        handled.get(),
        1,
        "the complete frame is served exactly once"
    );
    assert_eq!(seen_padding.get(), Some(padding));
    let mut header = [0u8; 4];
    client.read_exact(&mut header).expect("reply header");
    let length = frame_length(header);
    let mut body = vec![0u8; length];
    client.read_exact(&mut body).expect("reply body");
    let response: RpcResponse = serde_json::from_slice(&body).expect("response json");
    assert_eq!(response.status, Status::Ok);
    assert_eq!(server.pending(), 0, "the one-shot connection is closed");
    let mut trailing = [0u8; 1];
    match client.read(&mut trailing) {
        Ok(0) => {}
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("the one-shot reply must be followed by close only: {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn an_oversized_header_is_refused_on_the_fourth_byte_without_a_body() {
    use std::io::{Read, Write};

    let (root, mut server) = framing_server("oversized-header");
    let now = Instant::now();
    let mut client = std::os::unix::net::UnixStream::connect(server.path()).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let header = ((MAX_REQUEST_BYTES + 1) as u32).to_be_bytes();
    let mut handler = |_cred: &PeerCred, _request: &RpcRequest| -> Handled {
        panic!("no handler may run for an oversized frame")
    };
    client.write_all(&header[..3]).expect("first three bytes");
    pump_with(&mut server, now, &mut handler);
    pump_with(&mut server, now, &mut handler);
    assert_eq!(server.pending(), 1, "three header bytes are incomplete");
    client.write_all(&header[3..]).expect("fourth byte");
    pump_with(&mut server, now, &mut handler);
    pump_with(&mut server, now, &mut handler);
    assert_eq!(
        server.pending(),
        0,
        "the oversized header must be refused immediately without waiting for a body"
    );
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).expect("refusal");
    assert!(!reply.is_empty());
    let length = frame_length([reply[0], reply[1], reply[2], reply[3]]);
    let response: RpcResponse =
        serde_json::from_slice(&reply[4..4 + length]).expect("response json");
    assert_eq!(response.status, Status::Refused);
    assert!(
        response.error.unwrap_or_default().contains("exceeds"),
        "the refusal names the request cap"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn a_slow_partial_connection_does_not_starve_another_client() {
    use std::io::{Read, Write};

    let (root, mut server) = framing_server("fair");
    let now = Instant::now();
    let mut slow = std::os::unix::net::UnixStream::connect(server.path()).expect("slow connect");
    let header = (MAX_REQUEST_BYTES as u32).to_be_bytes();
    slow.write_all(&header).expect("slow header");
    slow.write_all(&[b'{'; 4096]).expect("slow partial body");
    pump_with(
        &mut server,
        now,
        &mut |_cred: &PeerCred, _request: &RpcRequest| {
            Handled::Reply(RpcResponse::refused("", "unreachable".to_string()))
        },
    );
    pump_with(
        &mut server,
        now,
        &mut |_cred: &PeerCred, _request: &RpcRequest| {
            Handled::Reply(RpcResponse::refused("", "unreachable".to_string()))
        },
    );
    assert_eq!(server.pending(), 1);

    let mut fast = std::os::unix::net::UnixStream::connect(server.path()).expect("fast connect");
    fast.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let fast_body = serde_json::to_vec(&request("profile-list")).expect("fast body");
    fast.write_all(&encode_frame(&fast_body))
        .expect("fast request");
    let handled_fast = std::cell::Cell::new(false);
    let mut handler = |_cred: &PeerCred, request: &RpcRequest| -> Handled {
        handled_fast.set(true);
        Handled::Reply(RpcResponse::ok(
            &request.request_id,
            serde_json::json!({"ok": true}),
        ))
    };
    pump_with(&mut server, now, &mut handler);
    pump_with(&mut server, now, &mut handler);
    assert!(
        handled_fast.get(),
        "the complete client must be served while the slow one is incomplete"
    );
    assert_eq!(
        server.pending(),
        1,
        "the slow partial connection remains pending"
    );
    let mut reply = Vec::new();
    fast.read_to_end(&mut reply).expect("fast reply");
    assert!(!reply.is_empty());
    drop(slow);
    let _ = std::fs::remove_dir_all(&root);
}
