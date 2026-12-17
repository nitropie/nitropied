use super::*;

#[test]
fn method_errors_use_the_canonical_text() {
    let message = zbus::Message::signal("/a", "org.example.Interface", "Changed")
        .expect("builder")
        .build(&())
        .expect("message");
    let name =
        zbus::names::OwnedErrorName::try_from("org.bluez.Error.NotReady").expect("error name");
    let error = zbus::Error::MethodError(name, Some("adapter off".to_string()), message);
    assert_eq!(
        describe_bus_error(&error),
        "The Bluetooth adapter is not ready: adapter off"
    );

    let message = zbus::Message::signal("/a", "org.example.Interface", "Changed")
        .expect("builder")
        .build(&())
        .expect("message");
    let name = zbus::names::OwnedErrorName::try_from("org.bluez.Error.Failed").expect("error name");
    let failed = zbus::Error::MethodError(
        name,
        Some("br-connection-profile-unavailable".to_string()),
        message,
    );
    assert_eq!(
        describe_bus_error(&failed),
        "br-connection-profile-unavailable",
        "org.bluez.Error.Failed prefers the reason"
    );
}
