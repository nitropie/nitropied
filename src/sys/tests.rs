use super::{
    interface_ipv4, scrub_optional_string, scrub_string, write_json_document, zeroize_volatile,
};
use std::io::{self, Write};

#[test]
fn secret_buffers_are_zeroed_volatilely() {
    let mut bytes = b"correct horse battery".to_vec();
    zeroize_volatile(&mut bytes);
    assert!(
        bytes.iter().all(|byte| *byte == 0),
        "every byte must be overwritten"
    );

    let mut credential = String::from("123456");
    scrub_string(&mut credential);
    assert!(credential.is_empty(), "the credential is cleared");

    let mut optional = Some(String::from("654321"));
    scrub_optional_string(&mut optional);
    assert_eq!(optional, None, "the optional credential is cleared");
}

#[derive(Default)]
struct RecordingWriter {
    writes: Vec<Vec<u8>>,
}

impl Write for RecordingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.writes.push(bytes.to_vec());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn one_json_event_is_one_complete_write() {
    let mut writer = RecordingWriter::default();
    let document = serde_json::json!({
        "event": "wifi-connect",
        "detail": "a \"quoted\" detail",
    })
    .to_string();
    write_json_document(&mut writer, &document).expect("write the event");
    assert_eq!(writer.writes.len(), 1, "writes: {:?}", writer.writes);
    let line = &writer.writes[0];
    assert_eq!(line.last(), Some(&b'\n'), "the line ends with a newline");
    let parsed: serde_json::Value =
        serde_json::from_slice(&line[..line.len() - 1]).expect("one complete JSON object");
    assert_eq!(parsed["event"], "wifi-connect");
    assert_eq!(parsed["detail"], "a \"quoted\" detail");
}

#[test]
fn the_previous_multi_piece_style_put_the_prefix_on_its_own_write() {
    let mut writer = RecordingWriter::default();
    write!(writer, "{{\"event\":\"").expect("prefix");
    write!(writer, "wifi-connect").expect("event");
    write!(writer, "\",\"detail\":\"\"}}").expect("closing");
    writer.write_all(b"\n").expect("newline");
    assert!(writer.writes.len() > 1, "writes: {:?}", writer.writes);
    assert_eq!(writer.writes[0].as_slice(), b"{\"event\":\"");
    assert!(writer.writes[0].len() < 20);
}

#[test]
fn interface_ipv4_finds_the_loopback_interface() {
    let address = interface_ipv4("lo").or_else(|| interface_ipv4("lo0"));
    assert_eq!(
        address.as_deref(),
        Some("127.0.0.1"),
        "the loopback interface has the IPv4 loopback address"
    );
}

#[test]
fn interface_ipv4_refuses_missing_and_invalid_names() {
    assert_eq!(interface_ipv4("nitropie-no-such-interface"), None);
    assert_eq!(interface_ipv4(""), None);
    assert_eq!(interface_ipv4("lo\0suffix"), None);
    assert_eq!(interface_ipv4("\0"), None);
}
