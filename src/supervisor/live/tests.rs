use super::*;

fn fact(
    id: &str,
    display_name: &str,
    avatar: &str,
    role: &str,
    require_for_login: bool,
    must_set_password: bool,
    has_passcode: bool,
) -> ProfileFacts {
    ProfileFacts {
        id: id.to_string(),
        display_name: display_name.to_string(),
        avatar: avatar.to_string(),
        role: role.to_string(),
        require_for_login,
        require_for_kiosk: false,
        must_set_password,
        has_passcode,
    }
}

#[test]
fn view_plan_is_unchanged_when_the_rows_match() {
    let current = vec![fact("a", "Alice", "dog", "admin", true, false, true)];
    let live = current.clone();
    assert_eq!(
        plan_view(&current, &live, false, false, false),
        ViewPlan::Unchanged
    );
}

#[test]
fn view_plan_republishes_the_catalog_for_a_flag_change() {
    let current = vec![fact("a", "Alice", "dog", "admin", true, false, true)];
    // The break-glass reset clears the hash and forces a first-login set.
    let live = vec![fact("a", "Alice", "dog", "admin", true, true, false)];
    assert_eq!(
        plan_view(&current, &live, false, false, false),
        ViewPlan::Narrow {
            catalog: true,
            bundle: false
        }
    );
}

#[test]
fn view_plan_republishes_the_bundle_for_a_metadata_change() {
    let current = vec![fact("a", "Alice", "dog", "admin", true, false, true)];
    let live = vec![fact("a", "Alicia", "cat", "admin", true, false, true)];
    assert_eq!(
        plan_view(&current, &live, false, false, false),
        ViewPlan::Narrow {
            catalog: true,
            bundle: true
        }
    );
}

#[test]
fn view_plan_runs_the_full_refresh_for_an_id_change() {
    let current = vec![fact("a", "Alice", "dog", "admin", true, false, true)];
    let live = vec![
        fact("a", "Alice", "dog", "admin", true, false, true),
        fact("b", "Bob", "cat", "user", false, false, false),
    ];
    assert_eq!(
        plan_view(&current, &live, false, false, false),
        ViewPlan::Full
    );
}

#[test]
fn view_plan_runs_the_full_refresh_for_a_guest_switch() {
    let current = vec![fact("a", "Alice", "dog", "admin", true, false, true)];
    let live = current.clone();
    assert_eq!(
        plan_view(&current, &live, true, false, false),
        ViewPlan::Full
    );
}

#[test]
fn view_plan_republishes_only_what_the_switch_reaches() {
    let current = vec![fact("a", "Alice", "dog", "admin", true, false, true)];
    let live = current.clone();
    // Self-signup is in the catalog; a seed-defaults change only reaches
    // the settings bundle.
    assert_eq!(
        plan_view(&current, &live, false, true, false),
        ViewPlan::Narrow {
            catalog: true,
            bundle: false
        }
    );
    assert_eq!(
        plan_view(&current, &live, false, false, true),
        ViewPlan::Narrow {
            catalog: false,
            bundle: true
        }
    );
}

#[test]
fn live_view_fails_closed_when_the_database_is_missing() {
    let error = live_view(Path::new("/nonexistent/device.db")).expect_err("must refuse");
    assert!(
        error.0.contains("device.db") || error.0.contains("cannot open"),
        "{}",
        error.0
    );
}

#[test]
fn live_seed_defaults_follow_the_device_database() {
    let root = std::env::temp_dir().join(format!("nitropie-live-seeds-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("device.db");
    let seeds = [domain::SettingValue {
        name: "Theme".to_string(),
        kind: "string".to_string(),
        value: "linear".to_string(),
    }];
    crate::device::Device::create(&path, &seeds, &[], "2026-12-01T00:00:00Z")
        .expect("device database");
    let mut device = crate::device::Device::open(&path).expect("open");
    let live = live_defaults(&device).expect("live seeds").0;
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].name, "Theme");
    assert_eq!(live[0].value, "linear");

    let update = [domain::SettingValue {
        name: "Theme".to_string(),
        kind: "string".to_string(),
        value: "dark".to_string(),
    }];
    device
        .update_device_settings(
            "system",
            crate::domain::SCOPE_DEFAULTS,
            &crate::device::DeviceSettingsUpdate {
                enforced: None,
                settings: &update,
                unset_keys: &[],
                guest_passcode: None,
                summary: "Set the factory seed",
            },
            "2026-12-01T00:00:00Z",
        )
        .expect("update seeds");
    let live = live_defaults(&device).expect("live seeds").0;
    assert_eq!(live[0].value, "dark");
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn the_hardware_wakeup_pushes_a_snapshot_frame() {
    use std::io::{Read, Write};

    let root = std::env::temp_dir().join(format!(
        "nitropied-hardware-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("root");
    let mut server = rpc::RpcServer::bind(&root, (sys::geteuid(), sys::getegid())).expect("bind");
    let state = HardwareState::new().expect("eventfd");
    let snapshots = state.snapshots.clone();
    server.set_snapshot_source(move |topic| snapshots.get(topic));

    let mut client = std::os::unix::net::UnixStream::connect(server.path()).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let mut request = rpc::RpcRequest::new(
        "0123456789abcdef0123456789abcdef".to_string(),
        "subscribe",
        Some(crate::protocol::CHOOSER_SOURCE.to_string()),
        Some("ffffffffffffffffffffffffffffffff".to_string()),
        rpc::RpcPayload::default(),
    );
    request.payload.topics = Some(vec!["bluetooth".to_string()]);
    client
        .write_all(&rpc::encode_frame(
            &serde_json::to_vec(&request).expect("encode"),
        ))
        .expect("write");

    let mut served = false;
    for _ in 0..100 {
        let mut fds = Vec::new();
        let slots = server.append_poll(&mut fds);
        let mut wait = fds.clone();
        for entry in &mut wait {
            entry.revents = 0;
        }
        let _ = sys::poll(&mut wait, 20);
        server.service(&wait, &slots, Instant::now(), &mut |_cred, request| {
            served = true;
            let topics = rpc::requested_topics(request).expect("topics");
            let subscribed: Vec<&str> = topics.iter().map(|topic| topic.name()).collect();
            rpc::Handled::Subscribed {
                response: rpc::RpcResponse::ok(
                    &request.request_id,
                    serde_json::json!({"subscribed": subscribed,
                        "snapshots": {"bluetooth": state.snapshots.get(rpc::Topic::Bluetooth)}}),
                ),
                topics,
            }
        });
        if served {
            break;
        }
    }
    assert!(served, "the subscribe was never served");
    assert_eq!(server.subscriber_count(), 1);

    let mut header = [0u8; 4];
    client.read_exact(&mut header).expect("response header");
    let mut body = vec![0u8; rpc::frame_length(header)];
    client.read_exact(&mut body).expect("response body");
    let response: rpc::RpcResponse = serde_json::from_slice(&body).expect("response");
    assert_eq!(response.status, rpc::Status::Ok);

    state
        .publish(
            rpc::Topic::Bluetooth,
            serde_json::json!({"available": true, "sequence": 9}),
        )
        .expect("publish");
    let mut fds = [libc::pollfd {
        fd: state.wake.fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    sys::poll(&mut fds, 200).expect("poll");
    assert!(
        fds[0].revents & libc::POLLIN != 0,
        "the publish must make the eventfd readable"
    );
    service_hardware_wake(&state, &mut server, Instant::now()).expect("broadcast");

    let mut header = [0u8; 4];
    client.read_exact(&mut header).expect("event header");
    let mut body = vec![0u8; rpc::frame_length(header)];
    client.read_exact(&mut body).expect("event body");
    let event: serde_json::Value = serde_json::from_slice(&body).expect("event");
    assert_eq!(event["schema"], serde_json::json!("nitropie.rpc-event"));
    assert_eq!(event["version"], serde_json::json!(1));
    assert_eq!(event["topic"], serde_json::json!("bluetooth"));
    assert_eq!(event["snapshot"]["sequence"], serde_json::json!(9));

    drop(client);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn onboarding_live_authority_uses_the_onboarding_source() {
    let pid = 4242;
    let nonce = "ffffffffffffffffffffffffffffffff";

    let onboarding = live_authority_for(&Route::Onboarding, pid, nonce);
    assert_eq!(
        onboarding.source.as_deref(),
        Some(crate::protocol::ONBOARDING_SOURCE)
    );
    assert_eq!(onboarding.pid, Some(pid));
    assert_eq!(onboarding.nonce.as_deref(), Some(nonce));

    let chooser = live_authority_for(&Route::Chooser, pid, nonce);
    assert_eq!(
        chooser.source.as_deref(),
        Some(crate::protocol::CHOOSER_SOURCE)
    );

    let profile = live_authority_for(
        &Route::Profile("aaa11111-1111-4111-8111-111111111111".to_string()),
        pid,
        nonce,
    );
    assert_eq!(
        profile.source.as_deref(),
        Some("aaa11111-1111-4111-8111-111111111111")
    );

    // The onboarding child can subscribe with its own source, which the
    // chooser-labelled ready line would have refused.
    let mut request = rpc::RpcRequest::new(
        "0123456789abcdef0123456789abcdef".to_string(),
        "subscribe",
        Some(crate::protocol::ONBOARDING_SOURCE.to_string()),
        Some(nonce.to_string()),
        rpc::RpcPayload::default(),
    );
    request.payload.topics = Some(vec!["bluetooth".to_string()]);
    let cred = rpc::PeerCred {
        uid: crate::sys::geteuid(),
        gid: crate::sys::getegid(),
        pid,
    };
    assert!(rpc::authorize_subscribe(
        &cred,
        &rpc::SessionTrust::legacy(crate::sys::geteuid()),
        &onboarding,
        &request,
        std::path::Path::new("/nonexistent/device.db"),
    )
    .is_ok());
}

#[test]
fn hardware_snapshots_publish_each_topic_and_track_dirty_bits() {
    let snapshots = HardwareSnapshots::new();
    assert!(snapshots.take_dirty().is_empty());

    let wifi = serde_json::json!({"available": true, "interfaceName": "wlan0"});
    snapshots.publish(rpc::Topic::Wifi, wifi.clone());
    assert_eq!(snapshots.get(rpc::Topic::Wifi), wifi);
    assert_eq!(
        snapshots.get(rpc::Topic::Bluetooth),
        rpc::unavailable_bluetooth_snapshot()
    );
    assert_eq!(snapshots.take_dirty(), vec![rpc::Topic::Wifi]);
    assert!(snapshots.take_dirty().is_empty());

    let bluetooth = serde_json::json!({"available": true});
    snapshots.publish(rpc::Topic::Bluetooth, bluetooth.clone());
    assert_eq!(snapshots.get(rpc::Topic::Bluetooth), bluetooth);
    assert_eq!(snapshots.take_dirty(), vec![rpc::Topic::Bluetooth]);

    snapshots.publish(rpc::Topic::Wifi, wifi.clone());
    snapshots.publish(rpc::Topic::Bluetooth, bluetooth.clone());
    let mut dirty = snapshots.take_dirty();
    dirty.sort_by_key(|topic| topic.name());
    assert_eq!(dirty, vec![rpc::Topic::Bluetooth, rpc::Topic::Wifi]);
}
