use super::*;
use std::io::Write;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;

fn nonblocking_pair() -> (UnixStream, UnixStream) {
    let (writer, reader) = UnixStream::pair().expect("socket pair");
    sys::set_nonblocking(reader.as_raw_fd(), true).expect("nonblocking reader");
    (writer, reader)
}

fn write_bytes(writer: &mut UnixStream, bytes: &[u8]) {
    writer.write_all(bytes).expect("write bytes");
}

fn header(length: usize) -> [u8; 4] {
    (length as u32).to_be_bytes()
}

#[test]
fn fragmented_headers_and_bodies_complete_only_when_whole() {
    let (mut writer, reader) = nonblocking_pair();
    let fd = reader.as_raw_fd();
    let mut frames = FrameReader::new(64);
    let header = header(10);
    let (head, body) = header.split_at(2);
    write_bytes(&mut writer, head);
    assert!(matches!(frames.read_available(fd), FrameRead::NeedMore));
    write_bytes(&mut writer, body);
    assert!(matches!(frames.read_available(fd), FrameRead::NeedMore));
    assert_eq!(frames.body(), b"");
    write_bytes(&mut writer, b"frag");
    assert!(matches!(frames.read_available(fd), FrameRead::NeedMore));
    assert_eq!(frames.body(), b"frag");
    write_bytes(&mut writer, b"mented");
    assert!(matches!(frames.read_available(fd), FrameRead::Complete));
    assert_eq!(frames.body(), b"fragmented");
    frames.finish_frame();
    assert_eq!(frames.body(), b"");
}

#[test]
fn oversized_headers_fail_immediately_without_allocating_or_reading_a_body() {
    let (mut writer, reader) = nonblocking_pair();
    let fd = reader.as_raw_fd();
    let mut frames = FrameReader::new(8);
    let mut bytes = header(9).to_vec();
    bytes.extend_from_slice(b"secret-body-bytes");
    write_bytes(&mut writer, &bytes);
    assert!(matches!(frames.read_available(fd), FrameRead::Oversized(9)));
    assert_eq!(frames.body_len, None);
    assert_eq!(frames.received, 0);
    assert_eq!(frames.body.capacity(), 0, "no body allocation");
    let mut remaining = [0u8; 32];
    let count = sys::read_fd(fd, &mut remaining).expect("read remaining bytes");
    assert_eq!(&remaining[..count], b"secret-body-bytes");
}

#[test]
fn a_maximum_sized_frame_is_read_in_bounded_budgeted_increments() {
    let (mut writer, reader) = nonblocking_pair();
    let fd = reader.as_raw_fd();
    let max = READ_BUDGET + 137;
    let body: Vec<u8> = (0..max).map(|index| (index % 251) as u8).collect();
    let expected = body.clone();
    let mut frame = header(max).to_vec();
    frame.extend_from_slice(&body);
    sys::set_socket_buffer(writer.as_raw_fd(), Some(1 << 20), Some(1 << 20))
        .expect("socket buffers");
    write_bytes(&mut writer, &frame);
    let mut frames = FrameReader::new(max);
    let mut calls = 0usize;
    loop {
        let header_before = frames.header_len;
        let received_before = frames.received;
        calls += 1;
        let outcome = frames.read_available(fd);
        let read_this_call =
            (frames.header_len - header_before) + frames.received.saturating_sub(received_before);
        assert!(
            read_this_call <= READ_BUDGET,
            "one poll read {read_this_call} bytes, over the budget"
        );
        assert!(
            frames.body.capacity() <= max,
            "a body larger than the frame limit was allocated: {}",
            frames.body.capacity()
        );
        match outcome {
            FrameRead::Complete => break,
            FrameRead::NeedMore => continue,
            other => panic!("unexpected outcome {other:?}"),
        }
    }
    assert_eq!(frames.body(), expected.as_slice());
    assert_eq!(frames.body().len(), max);
    assert!(calls >= 2, "a frame over one budget needs several polls");
    frames.finish_frame();
    assert!(
        frames.body.iter().all(|byte| *byte == 0),
        "the finished buffer must be zeroed"
    );
}

#[test]
fn trailing_pipelined_frames_stay_in_the_socket_for_the_next_read() {
    let (mut writer, reader) = nonblocking_pair();
    let fd = reader.as_raw_fd();
    let mut frames = FrameReader::new(32);
    let mut pipelined = header(5).to_vec();
    pipelined.extend_from_slice(b"first");
    pipelined.extend_from_slice(&header(6));
    pipelined.extend_from_slice(b"second");
    write_bytes(&mut writer, &pipelined);
    assert!(matches!(frames.read_available(fd), FrameRead::Complete));
    assert_eq!(frames.body(), b"first");
    frames.finish_frame();
    assert!(matches!(frames.read_available(fd), FrameRead::Complete));
    assert_eq!(frames.body(), b"second");
    frames.finish_frame();
}

#[test]
fn finishing_a_frame_scrubs_synthetic_credentials_from_the_buffer() {
    let (mut writer, reader) = nonblocking_pair();
    let fd = reader.as_raw_fd();
    let mut frames = FrameReader::new(64);
    let secret = br#"{"passcode":"482913","passphrase":"correct-horse"}"#;
    let mut frame = header(secret.len()).to_vec();
    frame.extend_from_slice(secret);
    write_bytes(&mut writer, &frame);
    assert!(matches!(frames.read_available(fd), FrameRead::Complete));
    assert!(frames.body().windows(6).any(|window| window == b"482913"));
    frames.finish_frame();
    assert!(
        frames.body.iter().all(|byte| *byte == 0),
        "every byte of the finished buffer must be overwritten"
    );
    assert_eq!(frames.body(), b"");
    assert_eq!(frames.header_len, 0);
}

#[test]
fn successive_frames_reuse_the_scrubbed_buffer_within_the_limit() {
    let (mut writer, reader) = nonblocking_pair();
    let fd = reader.as_raw_fd();
    let mut frames = FrameReader::new(16);
    for body in [&b"0123456789abcde"[..], b"0123456789abcdef", b"xyz"] {
        let mut frame = header(body.len()).to_vec();
        frame.extend_from_slice(body);
        write_bytes(&mut writer, &frame);
        assert!(matches!(frames.read_available(fd), FrameRead::Complete));
        assert_eq!(frames.body(), body);
        assert!(frames.body.capacity() <= 16);
        frames.finish_frame();
        assert!(frames.body.iter().all(|byte| *byte == 0));
    }
}

#[test]
fn scrubbing_also_covers_a_partially_received_frame() {
    let (mut writer, reader) = nonblocking_pair();
    let fd = reader.as_raw_fd();
    let mut frames = FrameReader::new(64);
    let mut frame = header(20).to_vec();
    frame.extend_from_slice(b"482913");
    write_bytes(&mut writer, &frame);
    assert!(matches!(frames.read_available(fd), FrameRead::NeedMore));
    assert_eq!(frames.body(), b"482913");
    frames.finish_frame();
    assert!(frames.body.iter().all(|byte| *byte == 0));
}
