use super::super::tests::recording_bluetooth;
use super::*;

#[cfg(target_os = "linux")]
use super::super::child::{child_env_for, parse_live_request, ChildGates};
#[cfg(target_os = "linux")]
use super::super::tests::{
    child_facts, exit_report, last, live_child, plan_route, seed_admin, seed_profile_route,
    start_child, supervisor_at, switch_request, temp_daemon, temp_supervisor, temp_supervisor_with,
    tree_paths, NONCE, SESSION_CGROUP,
};
#[cfg(target_os = "linux")]
use crate::runner::RunnerHost;

#[cfg(target_os = "linux")]
fn set_marker(root: &std::path::Path) {
    let connection =
        rusqlite::Connection::open(root.join("R").join("device.db")).expect("marker db");
    connection
        .execute(
            "INSERT INTO device_state (key, value_text) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value_text = excluded.value_text",
            rusqlite::params![crate::device::PENDING_WIPE_KEY, "factory-reset"],
        )
        .expect("set marker");
}

#[cfg(target_os = "linux")]
fn clear_marker(root: &std::path::Path) {
    let connection =
        rusqlite::Connection::open(root.join("R").join("device.db")).expect("marker db");
    connection
        .execute(
            "DELETE FROM device_state WHERE key = ?1",
            rusqlite::params![crate::device::PENDING_WIPE_KEY],
        )
        .expect("clear marker");
}

#[cfg(target_os = "linux")]
fn runner_roots_snapshot(root: &std::path::Path) -> Vec<String> {
    let mut paths = tree_paths(&root.join("P"));
    paths.extend(tree_paths(&root.join("R").join("guest")));
    paths.extend(tree_paths(&root.join("B")));
    paths
}

#[cfg(target_os = "linux")]
fn runner_cleanup_paths(supervisor: &Supervisor) -> serde_json::Value {
    serde_json::to_value(
        crate::wipe::runner_paths(
            &supervisor.ctx.derived.runtime_root,
            &supervisor.ctx.derived.profiles_root,
            &supervisor.ctx.derived.backup_root,
        )
        .expect("runner paths"),
    )
    .expect("cleanup json")
}

#[cfg(target_os = "linux")]
#[test]
fn plan_for_route_resyncs_the_database_before_resolving_the_child() {
    let (mut supervisor, root) = temp_supervisor("plan-sync");
    let now = "2026-12-01T00:00:00Z";
    let mut device =
        crate::device::Device::open(&supervisor.ctx.derived.device_db_path()).expect("device");
    let admin = device
        .create_admin("Admin", "dog", "123456", now)
        .expect("admin");
    let user = device
        .create_user("User", "cat", Some("123456"), now)
        .expect("user");
    device
        .set_role(&admin.id, &user.id, "admin")
        .expect("promote user");
    drop(device);
    supervisor.refresh().expect("refresh admin view");
    assert_eq!(
        supervisor
            .ctx
            .derived
            .profiles
            .iter()
            .find(|profile| profile.id == user.id)
            .expect("user")
            .role,
        "admin"
    );
    let mut device =
        crate::device::Device::open(&supervisor.ctx.derived.device_db_path()).expect("device");
    device
        .set_role(&admin.id, &user.id, "user")
        .expect("demote user");
    drop(device);
    let plan = supervisor
        .plan_for_route(&Route::Profile(user.id.clone()))
        .expect("plan");
    assert_eq!(
        plan.profile.as_ref().expect("profile").role,
        "user",
        "the plan must use the database authority, not the stale view"
    );
    let env = child_env_for(
        &supervisor.ctx,
        "profile",
        plan.profile.as_ref(),
        &plan.nonce,
        -1,
        ChildGates {
            guest_passcode: plan.guest_passcode.as_ref(),
            kiosk_gate: plan.kiosk_gate.as_ref(),
            display: plan.display.as_ref(),
        },
    );
    assert!(
        env.contains(&("NITROPIE_PROFILE_ROLE".to_string(), "user".to_string())),
        "the child environment must carry the database role"
    );
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[cfg(target_os = "linux")]
#[test]
fn child_started_requires_the_plan_and_matching_nonce_and_source() {
    let (mut supervisor, root) = temp_supervisor("started-plan");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    supervisor.trust.session_cgroup = Some("/test.scope".to_string());
    let facts = child_facts(4242, "/test.scope");
    let error = supervisor
        .session_child_started(4242, NONCE, &id, &facts)
        .expect_err("no plan");
    assert_eq!(error.0, "no session plan is outstanding");
    let value = plan_route(&mut supervisor, Route::Profile(id.clone()));
    let nonce = value["sessionNonce"].as_str().expect("nonce").to_string();
    let error = supervisor
        .session_child_started(4242, NONCE, &id, &facts)
        .expect_err("wrong nonce");
    assert_eq!(error.0, "the runner child does not match the plan");
    let error = supervisor
        .session_child_started(4242, &nonce, "chooser", &facts)
        .expect_err("wrong source");
    assert_eq!(error.0, "the runner child does not match the plan");
    assert!(supervisor.session.live.pid.is_none());
    assert_eq!(supervisor.session.plan.as_ref().expect("plan").nonce, nonce);
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn child_started_requires_a_positive_pid_inside_the_session_cgroup() {
    let (mut supervisor, root) = temp_supervisor("started-cgroup");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    supervisor.trust.session_cgroup = Some("/test.scope".to_string());
    let value = plan_route(&mut supervisor, Route::Profile(id.clone()));
    let nonce = value["sessionNonce"].as_str().expect("nonce").to_string();
    for pid in [0, -1] {
        let error =
            start_child(&mut supervisor, pid, &nonce, &id, "/test.scope").expect_err("invalid pid");
        assert_eq!(error.0, "the runner child is invalid");
    }
    let outside = crate::runner::fakes::FakeProc::new().cgroup(4242, "0::/elsewhere/4242");
    let error = supervisor
        .session_child_started(4242, &nonce, &id, &outside)
        .expect_err("outside cgroup");
    assert_eq!(error.0, "the runner child is outside the session cgroup");
    assert!(supervisor.session.live.pid.is_none());
    assert!(supervisor.session.plan.is_some());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn child_started_sets_live_writes_starting_state_and_consumes_the_plan() {
    let (mut supervisor, root) = temp_supervisor("started-ok");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    supervisor.trust.session_cgroup = Some("/test.scope".to_string());
    let value = plan_route(&mut supervisor, Route::Profile(id.clone()));
    let nonce = value["sessionNonce"].as_str().expect("nonce").to_string();
    let started = start_child(&mut supervisor, 4242, &nonce, &id, "/test.scope").expect("started");
    assert_eq!(started["live"], true);
    assert_eq!(started["pid"], 4242);
    assert_eq!(started["source"], id);
    assert_eq!(started["nonce"], nonce);
    assert_eq!(
        supervisor.session.live,
        live_authority_for(&Route::Profile(id.clone()), 4242, &nonce)
    );
    assert!(supervisor.session.plan.is_none());
    let state = protocol::read_state(&supervisor.ctx.session_root)
        .expect("state")
        .expect("starting state");
    assert_eq!(state.phase, "starting");
    assert_eq!(state.active.as_deref(), Some(id.as_str()));
    assert_eq!(state.nonce.as_deref(), Some(nonce.as_str()));
    let error =
        start_child(&mut supervisor, 4242, &nonce, &id, "/test.scope").expect_err("second started");
    assert_eq!(error.0, "no session plan is outstanding");
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn child_started_rejects_a_superseded_nonce() {
    let (mut supervisor, root) = temp_supervisor("started-supersede");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    supervisor.trust.session_cgroup = Some("/test.scope".to_string());
    let first = plan_route(&mut supervisor, Route::Profile(id.clone()));
    let old_nonce = first["sessionNonce"].as_str().expect("nonce").to_string();
    let second = supervisor.session_next().expect("supersede");
    let new_nonce = second["sessionNonce"].as_str().expect("nonce").to_string();
    let error =
        start_child(&mut supervisor, 4242, &old_nonce, &id, "/test.scope").expect_err("old nonce");
    assert_eq!(error.0, "the runner child does not match the plan");
    assert_eq!(
        supervisor.session.plan.as_ref().expect("plan").nonce,
        new_nonce
    );
    assert!(supervisor.session.live.pid.is_none());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn child_ready_requires_the_live_child_and_is_idempotent() {
    let (mut supervisor, root) = temp_supervisor("ready-sequence");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    supervisor.trust.session_cgroup = Some("/test.scope".to_string());
    let value = plan_route(&mut supervisor, Route::Profile(id.clone()));
    let nonce = value["sessionNonce"].as_str().expect("nonce").to_string();
    let error = supervisor
        .session_child_ready(4242, &nonce)
        .expect_err("ready before started");
    assert_eq!(error.0, "the runner child does not match the live session");
    assert!(protocol::read_last(&supervisor.ctx.session_root)
        .expect("last")
        .is_none());
    start_child(&mut supervisor, 4242, &nonce, &id, "/test.scope").expect("started");
    let error = supervisor
        .session_child_ready(4343, &nonce)
        .expect_err("wrong pid");
    assert_eq!(error.0, "the runner child does not match the live session");
    let error = supervisor
        .session_child_ready(4242, NONCE)
        .expect_err("wrong nonce");
    assert_eq!(error.0, "the runner child does not match the live session");
    assert!(protocol::read_last(&supervisor.ctx.session_root)
        .expect("last")
        .is_none());
    let ready = supervisor
        .session_child_ready(4242, &nonce)
        .expect("first ready");
    assert_eq!(ready["phase"], "running");
    assert_eq!(ready["lastProfile"], id);
    let committed = protocol::read_last(&supervisor.ctx.session_root)
        .expect("last")
        .expect("committed");
    assert_eq!(committed.profile_id, id);
    let state = protocol::read_state(&supervisor.ctx.session_root)
        .expect("state")
        .expect("running state");
    assert_eq!(state.phase, "running");
    assert_eq!(state.active.as_deref(), Some(id.as_str()));
    let again = supervisor
        .session_child_ready(4242, &nonce)
        .expect("second ready");
    assert_eq!(again, ready);
    assert_eq!(
        protocol::read_last(&supervisor.ctx.session_root)
            .expect("last")
            .expect("committed")
            .committed_at,
        committed.committed_at
    );
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn child_ready_clears_the_notice_and_resets_the_startup_attempt() {
    let (mut supervisor, root) = temp_supervisor("ready-side-effects");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    supervisor.trust.session_cgroup = Some("/test.scope".to_string());
    let value = plan_route(&mut supervisor, Route::Profile(id.clone()));
    let nonce = value["sessionNonce"].as_str().expect("nonce").to_string();
    start_child(&mut supervisor, 4242, &nonce, &id, "/test.scope").expect("started");
    let notice = supervisor.ctx.session_root.join(layout::NOTICE_FILE);
    protocol::write_notice(
        &supervisor.ctx.session_root,
        "start-failed",
        Some(&id),
        "boom",
        "2026-12-01T00:00:00Z",
    )
    .expect("notice");
    supervisor.session.startup_attempt = 3;
    supervisor.session_child_ready(4242, &nonce).expect("ready");
    assert!(!notice.exists());
    assert_eq!(supervisor.session.startup_attempt, 0);
    protocol::write_notice(
        &supervisor.ctx.session_root,
        "start-failed",
        Some(&id),
        "again",
        "2026-12-01T00:00:01Z",
    )
    .expect("notice again");
    supervisor.session.startup_attempt = 2;
    let again = supervisor
        .session_child_ready(4242, &nonce)
        .expect("second ready");
    assert_eq!(again["phase"], "running");
    assert!(notice.exists());
    assert_eq!(supervisor.session.startup_attempt, 2);
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn child_ready_notice_removal_failure_is_refused_and_retryable() {
    let (mut supervisor, root) = temp_supervisor("ready-notice-failure");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    supervisor.trust.session_cgroup = Some("/test.scope".to_string());
    let value = plan_route(&mut supervisor, Route::Profile(id.clone()));
    let nonce = value["sessionNonce"].as_str().expect("nonce").to_string();
    start_child(&mut supervisor, 4242, &nonce, &id, "/test.scope").expect("started");
    let notice = supervisor.ctx.session_root.join(layout::NOTICE_FILE);
    std::fs::create_dir(&notice).expect("notice directory");
    let error = supervisor
        .session_child_ready(4242, &nonce)
        .expect_err("removal failure");
    assert_eq!(error.0, "the session notice could not be cleared");
    assert!(supervisor.session.ready_nonce.is_none());
    assert!(protocol::read_last(&supervisor.ctx.session_root)
        .expect("last")
        .is_none());
    std::fs::remove_dir(&notice).expect("remove notice directory");
    supervisor.session_child_ready(4242, &nonce).expect("retry");
    assert_eq!(
        supervisor.session.ready_nonce.as_deref(),
        Some(nonce.as_str())
    );
    assert!(protocol::read_last(&supervisor.ctx.session_root)
        .expect("last")
        .is_some());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn child_ready_chooser_and_onboarding_clear_the_notice_and_reset_the_attempt() {
    let (mut supervisor, root) = temp_supervisor("ready-other-kinds");
    supervisor.trust.session_cgroup = Some("/test.scope".to_string());
    let notice = supervisor.ctx.session_root.join(layout::NOTICE_FILE);
    for route in [Route::Chooser, Route::Onboarding] {
        supervisor.session.live = rpc::LiveAuthority::default();
        let value = plan_route(&mut supervisor, route.clone());
        let nonce = value["sessionNonce"].as_str().expect("nonce").to_string();
        let source = match route {
            Route::Chooser => protocol::CHOOSER_SOURCE,
            Route::Onboarding => protocol::ONBOARDING_SOURCE,
            Route::Profile(_) => unreachable!(),
        };
        start_child(&mut supervisor, 4242, &nonce, source, "/test.scope").expect("started");
        protocol::write_notice(
            &supervisor.ctx.session_root,
            "start-failed",
            None,
            "boom",
            "2026-12-01T00:00:00Z",
        )
        .expect("notice");
        supervisor.session.startup_attempt = 2;
        let ready = supervisor.session_child_ready(4242, &nonce).expect("ready");
        assert!(ready["lastProfile"].is_null());
        assert!(!notice.exists());
        assert_eq!(supervisor.session.startup_attempt, 0);
    }
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn cleanup_deferred_queues_dedupes_and_returns_in_both_paths() {
    let (mut supervisor, root) = temp_supervisor_with("cleanup-deferred", true);
    seed_admin(&mut supervisor);
    let victim = supervisor.ctx.derived.profiles_root.join("victim");
    std::fs::create_dir_all(&victim).expect("victim");
    let deferred = vec![victim.clone()];
    supervisor.cleanup.queue(&deferred).expect("first cleanup");
    supervisor.cleanup.queue(&deferred).expect("second cleanup");
    assert!(victim.exists());
    assert_eq!(supervisor.cleanup.deferred, deferred);
    let normal = plan_route(&mut supervisor, Route::Chooser);
    assert_eq!(
        normal["cleanupPaths"],
        serde_json::json!([victim.to_string_lossy()])
    );
    set_marker(&root);
    let marked = supervisor.session_next().expect("marker");
    let paths = marked["cleanupPaths"].as_array().expect("paths");
    assert!(paths.contains(&serde_json::json!(victim.to_string_lossy())));
    assert!(paths.len() > 1);
    clear_marker(&root);
    runner::RunnerHost::runner_disconnected(&mut supervisor);
    assert_eq!(supervisor.cleanup.deferred, deferred);
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn child_started_and_ready_do_not_touch_the_runner_owned_roots() {
    use std::os::unix::fs::PermissionsExt;
    assert_ne!(sys::geteuid(), 0, "this test must not run as root");
    let (mut supervisor, root) = temp_supervisor("started-no-touch");
    seed_admin(&mut supervisor);
    supervisor.trust.session_cgroup = Some("/test.scope".to_string());
    let value = plan_route(&mut supervisor, Route::Chooser);
    let nonce = value["sessionNonce"].as_str().expect("nonce").to_string();
    let roots = [
        supervisor.ctx.derived.profiles_root.clone(),
        supervisor.ctx.derived.runtime_root.join("guest"),
        supervisor.ctx.derived.backup_root.clone(),
    ];
    std::fs::create_dir_all(&roots[1]).expect("guest tree");
    for path in &roots {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000))
            .expect("make a runner-owned root unreadable");
    }
    start_child(
        &mut supervisor,
        4242,
        &nonce,
        protocol::CHOOSER_SOURCE,
        "/test.scope",
    )
    .expect("started");
    supervisor.session_child_ready(4242, &nonce).expect("ready");
    for path in &roots {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750))
            .expect("restore a runner-owned root");
    }
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_next_issues_a_plan_with_the_route_nonce_and_gates() {
    let (mut supervisor, root) = temp_supervisor("next-plan");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    let value = plan_route(&mut supervisor, Route::Profile(id.clone()));
    assert_eq!(
        value["route"],
        serde_json::json!({"kind": "profile", "profileId": id})
    );
    assert_eq!(value["profileEntry"]["id"], id);
    assert_eq!(value["role"], "admin");
    assert_eq!(value["mustSetPassword"], false);
    assert!(value["kioskGate"].is_object());
    assert!(value["guestGate"].is_null());
    let nonce = value["sessionNonce"].as_str().expect("a nonce");
    assert_eq!(nonce.len(), 32);
    assert!(nonce.chars().all(|c| c.is_ascii_hexdigit()));
    let plan = supervisor
        .session
        .plan
        .as_ref()
        .expect("the outstanding plan");
    assert_eq!(plan.route, Route::Profile(id.clone()));
    assert_eq!(plan.nonce, nonce);
    assert_eq!(plan.source, id);
    assert_eq!(value["cleanupPaths"], serde_json::json!([]));
    assert_eq!(value["cleanupRequired"], serde_json::json!(false));
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn marker_set_returns_cleanup_only_and_drops_the_plan() {
    let (mut supervisor, root) = temp_supervisor("next-marker");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    let _ = plan_route(&mut supervisor, Route::Profile(id));
    assert!(supervisor.session.plan.is_some());
    set_marker(&root);
    let before = runner_roots_snapshot(&root);
    let value = supervisor.session_next().expect("marker session next");
    for key in [
        "route",
        "profileEntry",
        "sessionNonce",
        "role",
        "mustSetPassword",
        "kioskGate",
        "guestGate",
        "notice",
    ] {
        assert!(value[key].is_null(), "{key} must be null under the marker");
    }
    assert_eq!(value["cleanupPaths"], runner_cleanup_paths(&supervisor));
    assert_eq!(value["cleanupRequired"], serde_json::json!(true));
    assert!(supervisor.session.plan.is_none());
    assert_eq!(runner_roots_snapshot(&root), before);
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn marker_is_reread_from_the_database_on_every_call() {
    let (mut supervisor, root) = temp_supervisor("next-marker-fresh");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    supervisor.session.next_route = Some(Route::Profile(id));
    set_marker(&root);
    assert!(supervisor.session_next().expect("marked")["route"].is_null());
    clear_marker(&root);
    let value = supervisor.session_next().expect("cleared");
    assert_eq!(value["route"]["kind"], "profile");
    assert!(value["sessionNonce"].is_string());
    assert!(supervisor.session.plan.is_some());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn marker_is_seen_after_a_reopen_from_disk() {
    let (mut supervisor, root) = temp_supervisor("next-marker-reopen");
    seed_admin(&mut supervisor);
    set_marker(&root);
    drop(supervisor);
    let mut reopened = supervisor_at(&root, "next-marker-reopen");
    let value = reopened.session_next().expect("marked after reopen");
    assert!(value["route"].is_null());
    assert!(value["sessionNonce"].is_null());
    assert!(reopened.session.plan.is_none());
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_next_rereads_the_database_authority() {
    let (mut supervisor, root) = temp_supervisor("next-authority");
    let now = "2026-12-01T00:00:00Z";
    let mut device =
        crate::device::Device::open(&supervisor.ctx.derived.device_db_path()).expect("device");
    let admin = device
        .create_admin("Admin", "dog", "123456", now)
        .expect("admin");
    let user = device
        .create_user("User", "cat", Some("123456"), now)
        .expect("user");
    device
        .set_role(&admin.id, &user.id, "admin")
        .expect("promote user");
    drop(device);
    supervisor.refresh().expect("refresh admin view");
    let mut device =
        crate::device::Device::open(&supervisor.ctx.derived.device_db_path()).expect("device");
    device
        .set_role(&admin.id, &user.id, "user")
        .expect("demote user");
    drop(device);
    let value = plan_route(&mut supervisor, Route::Profile(user.id.clone()));
    assert_eq!(
        value["role"], "user",
        "the plan must use the database authority, not the stale view"
    );
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_next_refuses_while_a_child_is_live_without_state_change() {
    let (mut supervisor, root) = temp_supervisor("next-live");
    seed_admin(&mut supervisor);
    let value = plan_route(&mut supervisor, Route::Chooser);
    let nonce = value["sessionNonce"].as_str().expect("nonce").to_string();
    supervisor.session.live = live_authority_for(&Route::Chooser, 4242, NONCE);
    let error = supervisor.session_next().expect_err("live refusal");
    assert_eq!(error.0, "a child is still running");
    assert_eq!(
        supervisor
            .session
            .plan
            .as_ref()
            .expect("the plan is kept")
            .nonce,
        nonce
    );
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_next_supersedes_an_outstanding_plan_with_a_fresh_nonce() {
    let (mut supervisor, root) = temp_supervisor("next-supersede");
    seed_admin(&mut supervisor);
    let first = plan_route(&mut supervisor, Route::Chooser);
    let first_nonce = first["sessionNonce"].as_str().expect("nonce").to_string();
    let second = supervisor.session_next().expect("superseding session next");
    let second_nonce = second["sessionNonce"].as_str().expect("nonce").to_string();
    assert_ne!(first_nonce, second_nonce);
    let plan = supervisor
        .session
        .plan
        .as_ref()
        .expect("the replacement plan");
    assert_eq!(plan.nonce, second_nonce);
    assert_ne!(plan.nonce, first_nonce);
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_next_failure_before_issue_drops_the_plan_and_uses_the_fixed_refusal() {
    let (mut supervisor, root) = temp_supervisor("next-decide-failure");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    let _ = plan_route(&mut supervisor, Route::Chooser);
    assert!(supervisor.session.plan.is_some());
    supervisor.session.next_route = None;
    supervisor
        .write_state("running", Some(&id), None, Some(NONCE))
        .expect("persist the running state");
    supervisor.last = Some(last(&id));
    std::fs::create_dir(root.join("R").join(layout::NOTICE_FILE)).expect("notice directory");
    let error = supervisor
        .session_next()
        .expect_err("decide_initial failure");
    assert_eq!(error.0, "the session plan is unavailable");
    assert!(supervisor.session.plan.is_none());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_next_failure_stores_no_plan_and_drops_the_old_one() {
    let (mut supervisor, root) = temp_supervisor("next-failure");
    seed_admin(&mut supervisor);
    let _ = plan_route(&mut supervisor, Route::Chooser);
    assert!(supervisor.session.plan.is_some());
    supervisor.session.next_route = Some(Route::Profile(
        "ddd44444-4444-4444-8444-444444444444".to_string(),
    ));
    let error = supervisor.session_next().expect_err("unknown profile");
    assert_eq!(error.0, "the session plan is unavailable");
    assert!(supervisor.session.plan.is_none());
    assert!(supervisor.session.next_route.is_none());
    let recovered = supervisor
        .session_next()
        .expect("falls back to the recovery table");
    assert!(recovered["route"].is_object());
    assert!(supervisor.session.plan.is_some());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn disconnect_drops_the_plan_and_keeps_deferred_cleanup() {
    let (mut supervisor, root) = temp_supervisor("next-disconnect");
    seed_admin(&mut supervisor);
    let _ = plan_route(&mut supervisor, Route::Chooser);
    assert!(supervisor.session.plan.is_some());
    let deferred = std::path::PathBuf::from("/tmp/deferred-proof");
    supervisor.cleanup.deferred.push(deferred.clone());
    runner::RunnerHost::runner_disconnected(&mut supervisor);
    assert!(supervisor.session.plan.is_none());
    assert_eq!(supervisor.cleanup.deferred, vec![deferred]);
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn deferred_cleanup_stays_empty_on_every_session_next_path() {
    let (mut supervisor, root) = temp_supervisor("next-queue-pin");
    seed_admin(&mut supervisor);
    assert!(supervisor.cleanup.deferred.is_empty());
    let _ = plan_route(&mut supervisor, Route::Chooser);
    assert!(supervisor.cleanup.deferred.is_empty());
    let _ = supervisor.session_next().expect("supersede");
    assert!(supervisor.cleanup.deferred.is_empty());
    supervisor.session.live = live_authority_for(&Route::Chooser, 4242, NONCE);
    let _ = supervisor.session_next().expect_err("live refusal");
    assert!(supervisor.cleanup.deferred.is_empty());
    supervisor.session.live = rpc::LiveAuthority::default();
    set_marker(&root);
    let marked = supervisor.session_next().expect("marker");
    assert!(supervisor.cleanup.deferred.is_empty());
    assert_eq!(marked["cleanupPaths"], runner_cleanup_paths(&supervisor));
    clear_marker(&root);
    supervisor.session.next_route = Some(Route::Profile(
        "ddd44444-4444-4444-8444-444444444444".to_string(),
    ));
    let _ = supervisor.session_next().expect_err("plan failure");
    assert!(supervisor.cleanup.deferred.is_empty());
    let _ = plan_route(&mut supervisor, Route::Chooser);
    runner::RunnerHost::runner_disconnected(&mut supervisor);
    assert!(supervisor.cleanup.deferred.is_empty());
    assert!(supervisor.session.plan.is_none());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_next_does_not_touch_the_profiles_root() {
    use std::os::unix::fs::PermissionsExt;
    assert_ne!(sys::geteuid(), 0, "this test must not run as root");
    let (mut supervisor, root) = temp_supervisor("next-no-touch");
    seed_admin(&mut supervisor);
    supervisor.session.next_route = Some(Route::Chooser);
    let roots = [
        supervisor.ctx.derived.profiles_root.clone(),
        supervisor.ctx.derived.runtime_root.join("guest"),
        supervisor.ctx.derived.backup_root.clone(),
    ];
    std::fs::create_dir_all(&roots[1]).expect("guest tree");
    for path in &roots {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000))
            .expect("make a runner-owned root unreadable");
    }
    let value = supervisor.session_next().expect("session next");
    assert_eq!(value["route"]["kind"], "chooser");
    for path in &roots {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750))
            .expect("restore a runner-owned root");
    }
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_child_exited_requires_the_live_pid_and_revokes_authority() {
    let (mut supervisor, root) = temp_supervisor("exit-live");
    seed_admin(&mut supervisor);
    let error = supervisor
        .session_child_exited(exit_report(4242, 0, None, true, false))
        .expect_err("no live child");
    assert_eq!(error.0, "the runner child does not match the live session");
    live_child(&mut supervisor, Route::Chooser, 4242, true);
    let error = supervisor
        .session_child_exited(exit_report(4343, 0, None, true, false))
        .expect_err("wrong pid");
    assert_eq!(error.0, "the runner child does not match the live session");
    let invalid = runner::ChildExit {
        signal: 99,
        ..exit_report(4242, 0, None, true, false)
    };
    assert_eq!(
        supervisor
            .session_child_exited(invalid)
            .expect_err("invalid report")
            .0,
        "the runner exit report is invalid"
    );
    assert!(supervisor.session.live.pid.is_some());
    let value = supervisor
        .session_child_exited(exit_report(4242, 0, None, true, false))
        .expect("exited");
    assert_eq!(value["quit"], true);
    assert_eq!(value["exitCode"], 0);
    assert!(value["route"].is_null());
    assert_eq!(value["phase"], "stopped");
    assert_eq!(supervisor.session.live, rpc::LiveAuthority::default());
    assert!(supervisor.session.plan.is_none());
    assert!(supervisor.session.ready_nonce.is_none());
    let error = supervisor
        .session_child_exited(exit_report(4242, 0, None, true, false))
        .expect_err("second exit");
    assert_eq!(error.0, "the runner child does not match the live session");
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_child_exited_applies_the_legacy_transition_table() {
    let (mut supervisor, root) = temp_supervisor("exit-table");
    seed_admin(&mut supervisor);
    let now = "2026-12-01T00:00:00Z";
    let mut device =
        crate::device::Device::open(&supervisor.ctx.derived.device_db_path()).expect("device");
    device
        .create_user("User", "cat", Some("123456"), now)
        .expect("user");
    drop(device);
    supervisor.refresh().expect("refresh");
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    let profile = Route::Profile(id.clone());

    let nonce = live_child(&mut supervisor, profile.clone(), 5001, true);
    let _ = nonce;
    let crash = supervisor
        .session_child_exited(exit_report(5001, 7, None, true, false))
        .expect("crash");
    assert_eq!(crash["quit"], true);
    assert_eq!(crash["exitCode"], 7);
    assert!(crash["route"].is_null());

    live_child(&mut supervisor, profile.clone(), 5002, false);
    let early = supervisor
        .session_child_exited(exit_report(5002, 0, None, true, false))
        .expect("profile exit before ready");
    assert_eq!(early["quit"], false);
    assert_eq!(early["route"], serde_json::json!({"kind": "chooser"}));
    assert_eq!(early["backoffSeconds"], 0.0);
    assert_eq!(supervisor.session.startup_attempt, 0);
    assert!(supervisor
        .ctx
        .session_root
        .join(layout::NOTICE_FILE)
        .exists());
    assert_eq!(supervisor.session.next_route, Some(Route::Chooser));

    live_child(&mut supervisor, Route::Chooser, 5003, false);
    let started = std::time::Instant::now();
    let first = supervisor
        .session_child_exited(exit_report(5003, 1, None, true, false))
        .expect("chooser failure");
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    assert_eq!(first["route"], serde_json::json!({"kind": "chooser"}));
    assert_eq!(first["backoffSeconds"], supervisor.opts.backoff[0]);
    assert_eq!(supervisor.session.startup_attempt, 1);

    live_child(&mut supervisor, Route::Chooser, 5013, false);
    let second = supervisor
        .session_child_exited(exit_report(5013, 1, None, true, false))
        .expect("second chooser failure");
    assert_eq!(second["backoffSeconds"], supervisor.opts.backoff[1]);
    assert_eq!(supervisor.session.startup_attempt, 2);

    live_child(&mut supervisor, Route::Chooser, 5004, true);
    let chooser = supervisor
        .session_child_exited(exit_report(5004, 3, None, true, false))
        .expect("chooser exit without a selection");
    assert_eq!(chooser["quit"], false);
    assert_eq!(chooser["route"], serde_json::json!({"kind": "chooser"}));
    assert_eq!(chooser["backoffSeconds"], supervisor.opts.backoff[0]);

    let nonce = live_child(&mut supervisor, profile.clone(), 5005, true);
    let missing = supervisor
        .session_child_exited(exit_report(5005, protocol::SWITCH_EXIT, None, true, false))
        .expect("switch status without a request");
    assert_eq!(missing["quit"], true);
    assert_eq!(missing["exitCode"], 70);
    let _ = nonce;

    let nonce = live_child(&mut supervisor, profile.clone(), 5006, true);
    let stray = switch_request(
        &nonce,
        &id,
        protocol::CHOOSER_SOURCE,
        "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1",
    );
    let rejected = supervisor
        .session_child_exited(exit_report(5006, 1, Some(stray), true, false))
        .expect("request with another status");
    assert_eq!(rejected["quit"], true);
    assert_eq!(rejected["exitCode"], 1);

    let nonce = live_child(&mut supervisor, profile.clone(), 5007, true);
    let request = switch_request(&nonce, &id, "chooser", "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1");
    let accepted = supervisor
        .session_child_exited(exit_report(
            5007,
            protocol::SWITCH_EXIT,
            Some(request),
            true,
            false,
        ))
        .expect("switch to the chooser");
    assert_eq!(accepted["route"], serde_json::json!({"kind": "chooser"}));
    assert_eq!(accepted["phase"], "chooser");
    assert_eq!(accepted["quit"], false);
    assert_eq!(supervisor.session.next_route, Some(Route::Chooser));

    let nonce = live_child(&mut supervisor, profile.clone(), 5008, true);
    let request = switch_request(&nonce, &id, "chooser", "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1");
    let aborted = supervisor
        .session_child_exited(exit_report(
            5008,
            protocol::SWITCH_EXIT,
            Some(request),
            false,
            false,
        ))
        .expect("switch aborted by stragglers");
    assert_eq!(aborted["route"], route_json(&profile));
    assert!(supervisor
        .ctx
        .session_root
        .join(layout::NOTICE_FILE)
        .exists());

    let nonce = live_child(&mut supervisor, profile.clone(), 5009, true);
    let request = switch_request(&nonce, &id, "chooser", "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1");
    let residue = supervisor
        .session_child_exited(exit_report(
            5009,
            protocol::SWITCH_EXIT,
            Some(request),
            true,
            true,
        ))
        .expect("switch aborted by residue");
    assert_eq!(residue["route"], route_json(&profile));
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn a_single_permanent_profile_cannot_log_out_to_the_chooser() {
    let (mut supervisor, root) = temp_supervisor("logout-single-profile");
    seed_admin(&mut supervisor);
    assert_eq!(supervisor.user_count, 1);
    assert!(supervisor
        .ctx
        .profiles
        .iter()
        .any(|entry| entry.id == domain::GUEST_PROFILE_ID));
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    let nonce = live_child(&mut supervisor, Route::Profile(id.clone()), 7101, true);
    let raw = switch_request(&nonce, &id, "chooser", "91827364556473829182736455647382");
    let error = match parse_live_request(
        &raw,
        "profile",
        Some(&id),
        &nonce,
        &supervisor.ctx.profiles,
        &crate::rpc::RequestHistory::new(),
    ) {
        Ok(_) => panic!("single-profile logout was accepted"),
        Err(error) => error,
    };
    assert_eq!(error.0, "cannot log out to chooser with a single profile");
    let refused = supervisor
        .session_child_exited(exit_report(
            7101,
            protocol::SWITCH_EXIT,
            Some(raw),
            true,
            false,
        ))
        .expect("logout refusal");
    assert_eq!(refused["quit"], true);
    assert_eq!(refused["exitCode"], 70);
    assert!(refused["route"].is_null());

    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_child_started_after_a_switch_keeps_the_switching_phase() {
    let (mut supervisor, root) = temp_supervisor("exit-switch-phase");
    seed_admin(&mut supervisor);
    let now = "2026-12-01T00:00:00Z";
    let mut device =
        crate::device::Device::open(&supervisor.ctx.derived.device_db_path()).expect("device");
    let admin = supervisor.ctx.derived.profiles[0].id.clone();
    let user = device
        .create_user("User", "cat", Some("123456"), now)
        .expect("user");
    drop(device);
    supervisor.refresh().expect("refresh");
    let nonce = live_child(&mut supervisor, Route::Profile(admin.clone()), 5101, true);
    let request = switch_request(&nonce, &admin, &user.id, "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1");
    let exited = supervisor
        .session_child_exited(exit_report(
            5101,
            protocol::SWITCH_EXIT,
            Some(request),
            true,
            false,
        ))
        .expect("switch to the second user");
    assert_eq!(exited["phase"], "switching");
    assert_eq!(
        exited["route"],
        route_json(&Route::Profile(user.id.clone()))
    );
    assert!(supervisor.session.pending_switch);
    let next = supervisor.session_next().expect("next");
    let next_nonce = next["sessionNonce"].as_str().expect("nonce").to_string();
    start_child(&mut supervisor, 5102, &next_nonce, &user.id, SESSION_CGROUP).expect("started");
    let state = protocol::read_state(&supervisor.ctx.session_root)
        .expect("state")
        .expect("persisted state");
    assert_eq!(state.phase, "switching");
    assert!(!supervisor.session.pending_switch);
    supervisor
        .session_child_ready(5102, &next_nonce)
        .expect("ready");
    let state = protocol::read_state(&supervisor.ctx.session_root)
        .expect("state")
        .expect("persisted state");
    assert_eq!(state.phase, "running");
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn runner_loss_after_a_started_switch_plan_recovers_the_last_profile() {
    let (mut supervisor, root) = temp_daemon("runner-loss-after-start");
    seed_admin(&mut supervisor);
    let now = "2026-12-01T00:00:00Z";
    let mut device =
        crate::device::Device::open(&supervisor.ctx.derived.device_db_path()).expect("device");
    let admin = supervisor.ctx.derived.profiles[0].id.clone();
    let user = device
        .create_user("User", "cat", Some("123456"), now)
        .expect("user");
    drop(device);
    supervisor.refresh().expect("refresh");
    let nonce = live_child(&mut supervisor, Route::Profile(admin.clone()), 5101, true);
    let request = switch_request(&nonce, &admin, &user.id, "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1");
    let exited = supervisor
        .session_child_exited(exit_report(
            5101,
            protocol::SWITCH_EXIT,
            Some(request),
            true,
            false,
        ))
        .expect("switch to the second user");
    assert_eq!(exited["phase"], "switching");
    assert!(supervisor.session.pending_switch);
    let next = supervisor.session_next().expect("next");
    let next_nonce = next["sessionNonce"].as_str().expect("nonce").to_string();
    start_child(&mut supervisor, 5102, &next_nonce, &user.id, SESSION_CGROUP).expect("started");
    assert!(supervisor.session.next_route.is_none());
    runner::RunnerHost::runner_disconnected(&mut supervisor);
    let state = protocol::read_state(&supervisor.ctx.session_root)
        .expect("read state")
        .expect("persisted switch");
    assert_eq!(state.phase, "switching");
    assert_eq!(state.boot_id, supervisor.boot_id);
    assert_eq!(state.active.as_deref(), Some(admin.as_str()));
    assert_eq!(state.target.as_deref(), Some(user.id.as_str()));
    assert!(state.nonce.is_some());
    let recovered = supervisor
        .session_next()
        .expect("recover after the runner loss");
    assert_eq!(
        recovered["route"],
        route_json(&Route::Profile(admin.clone()))
    );
    let notice_text = recovered["notice"].as_str().expect("recovery notice");
    let notice: serde_json::Value = serde_json::from_str(notice_text).expect("notice json");
    assert_eq!(notice["kind"], "switch-interrupted");
    assert_eq!(notice["profileId"], serde_json::json!(admin));
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn disconnect_before_child_started_keeps_the_queued_route_until_started() {
    let (mut supervisor, root) = temp_daemon("runner-loss-before-start");
    let id = seed_profile_route(&mut supervisor);
    let route = Route::Profile(id.clone());
    supervisor.trust.session_cgroup = Some(SESSION_CGROUP.to_string());
    let first = supervisor.session_next().expect("first plan");
    assert_eq!(first["route"], route_json(&route));
    runner::RunnerHost::runner_disconnected(&mut supervisor);
    assert_eq!(supervisor.session.next_route.as_ref(), Some(&route));
    let second = supervisor.session_next().expect("kept queued route");
    assert_eq!(second["route"], route_json(&route));
    assert_eq!(supervisor.session.next_route.as_ref(), Some(&route));
    let nonce = second["sessionNonce"].as_str().expect("nonce").to_string();
    start_child(&mut supervisor, 5101, &nonce, &id, SESSION_CGROUP).expect("started");
    assert!(supervisor.session.next_route.is_none());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_child_exited_delete_user_delivers_the_persisted_profile_cleanup() {
    let (mut supervisor, root) = temp_supervisor_with("exit-delete", true);
    seed_admin(&mut supervisor);
    let now = "2026-12-01T00:00:00Z";
    let mut device =
        crate::device::Device::open(&supervisor.ctx.derived.device_db_path()).expect("device");
    let user = device
        .create_user("User", "cat", Some("123456"), now)
        .expect("user");
    drop(device);
    supervisor.refresh().expect("refresh");
    let tree = supervisor.ctx.derived.profiles_root.join(&user.id);
    std::fs::create_dir_all(&tree).expect("profile tree");
    let nonce = live_child(&mut supervisor, Route::Profile(user.id.clone()), 5201, true);
    let request = serde_json::to_vec(&serde_json::json!({
        "schema": protocol::ACTION_SCHEMA,
        "version": protocol::VERSION,
        "requestId": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "sessionNonce": nonce,
        "sourceProfileId": user.id,
        "action": "delete-user",
        "targetUserId": user.id,
    }))
    .expect("delete request");
    let exited = supervisor
        .session_child_exited(exit_report(
            5201,
            protocol::SWITCH_EXIT,
            Some(request),
            true,
            false,
        ))
        .expect("self delete");
    assert_eq!(exited["route"], serde_json::json!({"kind": "chooser"}));
    assert_eq!(
        exited["cleanupPaths"],
        serde_json::json!([tree.to_string_lossy()])
    );
    assert_eq!(exited["cleanupRequired"], serde_json::json!(true));
    assert!(tree.exists());
    assert!(supervisor.cleanup.deferred.is_empty());
    let device = crate::device::Device::open(&supervisor.ctx.derived.device_db_path())
        .expect("reopen device");
    assert_eq!(
        device.pending_profile_cleanups().expect("pending").len(),
        1,
        "the cleanup is durable until acknowledged"
    );
    drop(device);
    supervisor.session_cleanup_done().expect("cleanup done");
    assert!(supervisor.cleanup.deferred.is_empty());
    assert!(tree.exists());
    let device = crate::device::Device::open(&supervisor.ctx.derived.device_db_path())
        .expect("reopen device");
    assert!(device
        .pending_profile_cleanups()
        .expect("pending")
        .is_empty());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn deferred_factory_cleanup_queues_runner_paths_and_keeps_the_marker() {
    let (mut supervisor, root) = temp_supervisor_with("exit-factory", true);
    seed_admin(&mut supervisor);
    let leftover = supervisor.ctx.derived.profiles_root.join("leftover");
    std::fs::create_dir_all(&leftover).expect("leftover");
    set_marker(&root);
    supervisor
        .cleanup
        .queue(std::slice::from_ref(&leftover))
        .expect("deferred cleanup");
    assert_eq!(supervisor.cleanup.deferred, vec![leftover.clone()]);
    assert!(leftover.exists());
    assert!(CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker"));
    let next = supervisor.session_next().expect("next under the marker");
    assert!(next["route"].is_null());
    assert!(next["sessionNonce"].is_null());
    assert_eq!(next["cleanupRequired"], serde_json::json!(true));
    let listed: Vec<String> = next["cleanupPaths"]
        .as_array()
        .expect("cleanup paths")
        .iter()
        .map(|value| value.as_str().expect("path").to_string())
        .collect();
    assert!(listed.contains(&leftover.to_string_lossy().to_string()));
    supervisor.session_cleanup_done().expect("cleanup done");
    assert!(!CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker"));
    assert!(supervisor.cleanup.deferred.is_empty());
    assert!(leftover.exists());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_cleanup_done_clears_the_marker_only_after_it_was_delivered() {
    let (mut supervisor, root) = temp_supervisor_with("cleanup-marker", true);
    seed_admin(&mut supervisor);
    set_marker(&root);
    supervisor
        .session_cleanup_done()
        .expect("nothing delivered");
    assert!(CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker"));
    supervisor.session_next().expect("delivers the cleanup");
    supervisor.session_cleanup_done().expect("delivered");
    assert!(!CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker"));
    supervisor.session_cleanup_done().expect("idempotent");
    assert!(!CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker"));
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_cleanup_done_keeps_paths_queued_after_the_last_reply() {
    let (mut supervisor, root) = temp_supervisor_with("cleanup-queue", true);
    seed_admin(&mut supervisor);
    let delivered = std::path::PathBuf::from("/tmp/np-delivered");
    let late = std::path::PathBuf::from("/tmp/np-late");
    supervisor.cleanup.deferred.push(delivered.clone());
    let reply = plan_route(&mut supervisor, Route::Chooser);
    assert_eq!(reply["cleanupPaths"], serde_json::json!([delivered]));
    supervisor.cleanup.deferred.push(late.clone());
    supervisor.session_cleanup_done().expect("cleanup done");
    assert_eq!(supervisor.cleanup.deferred, vec![late]);
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn deferred_mode_never_touches_the_switch_request_file() {
    let (mut supervisor, root) = temp_supervisor_with("exit-request", true);
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    let file = supervisor
        .ctx
        .derived
        .runtime_root
        .join(layout::REQUEST_FILE);
    std::fs::create_dir_all(&supervisor.ctx.derived.runtime_root).expect("runtime root");
    std::fs::write(&file, b"{}").expect("request file");
    let nonce = live_child(&mut supervisor, Route::Profile(id.clone()), 5301, true);
    let stray = switch_request(&nonce, &id, "chooser", "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2");
    supervisor
        .session_child_exited(exit_report(5301, 1, Some(stray), true, false))
        .expect("exit with a stray request");
    assert!(file.exists());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn residue_detection() {
    let dir = std::env::temp_dir().join(format!("nitropie-residue-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("keep.json"), b"{}").unwrap();
    assert!(find_residue(&dir, false).is_none());
    std::fs::write(dir.join("x.tmp"), b"x").unwrap();
    assert!(find_residue(&dir, false).is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn runner_disconnect_cleanup_clears_live_closes_subscribers_and_stops_bluetooth_once() {
    use crate::bluetooth::BluetoothCommand;
    let mut live = rpc::LiveAuthority {
        pid: Some(4242),
        source: Some("aaa11111-1111-4111-8111-111111111111".to_string()),
        nonce: Some("ffffffffffffffffffffffffffffffff".to_string()),
    };
    let bluetooth = recording_bluetooth(true);
    let mut closed = Vec::new();
    cleanup_runner_channel(&mut live, |pid| closed.push(pid), &bluetooth);
    assert_eq!(closed, vec![4242]);
    assert!(live.pid.is_none());
    assert!(live.source.is_none());
    assert!(live.nonce.is_none());
    assert_eq!(
        *bluetooth.commands.lock().expect("commands"),
        vec![
            BluetoothCommand::StopDiscovery,
            BluetoothCommand::SetPairingEnabled(false),
        ]
    );

    cleanup_runner_channel(&mut live, |pid| closed.push(pid), &bluetooth);
    assert_eq!(closed, vec![4242], "cleanup must be idempotent");
    assert_eq!(
        bluetooth.commands.lock().expect("commands").len(),
        2,
        "a second cleanup must not issue the Bluetooth commands again"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn interrupted_empty_cleanup_clears_the_marker_on_ack_and_reaches_onboarding_after_restart() {
    let (mut supervisor, root) = temp_supervisor_with("clrempty", true);
    set_marker(&root);
    let next = supervisor
        .session_next()
        .expect("cleanup-only for empty roots");
    assert!(next["route"].is_null());
    assert_eq!(next["cleanupPaths"], serde_json::json!([]));
    assert_eq!(next["cleanupRequired"], serde_json::json!(true));
    assert!(CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker"));
    drop(supervisor);

    let mut reopened = supervisor_at(&root, "clrempty");
    assert!(CleanupDelivery::pending_wipe_set(&reopened.ctx.derived).expect("marker survived"));
    let again = reopened.session_next().expect("still requires cleanup");
    assert!(again["route"].is_null());
    assert_eq!(again["cleanupPaths"], serde_json::json!([]));
    assert_eq!(again["cleanupRequired"], serde_json::json!(true));
    assert_eq!(
        reopened.session_cleanup_done().expect("ack clears"),
        serde_json::json!({"cleared": true})
    );
    assert!(!CleanupDelivery::pending_wipe_set(&reopened.ctx.derived).expect("marker cleared"));
    assert_eq!(
        reopened
            .session_cleanup_done()
            .expect("duplicate ack is idempotent"),
        serde_json::json!({"cleared": true})
    );
    let onboarding = reopened.session_next().expect("onboarding route");
    assert_eq!(
        onboarding["route"],
        serde_json::json!({"kind": "onboarding"})
    );
    assert_eq!(onboarding["cleanupPaths"], serde_json::json!([]));
    assert_eq!(onboarding["cleanupRequired"], serde_json::json!(false));
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn failed_runner_cleanup_enumeration_keeps_the_marker_and_records_no_delivery() {
    let (mut supervisor, root) = temp_supervisor_with("clrenum", true);
    set_marker(&root);
    let profiles = supervisor.ctx.derived.profiles_root.clone();
    std::fs::remove_dir_all(&profiles).expect("remove profiles root");
    std::fs::write(&profiles, b"not a directory").expect("replace profiles root");
    let error = supervisor
        .session_next()
        .expect_err("enumeration must fail");
    assert!(
        error.0.contains("cannot list"),
        "unexpected enumeration refusal: {}",
        error.0
    );
    assert!(
        supervisor.cleanup.delivered.is_none(),
        "no delivery was recorded"
    );
    assert!(CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker preserved"));
    assert_eq!(
        supervisor.session_cleanup_done().expect("nothing to ack"),
        serde_json::json!({"cleared": true})
    );
    assert!(CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker still set"));

    let _ = std::fs::remove_file(&profiles);
    std::fs::create_dir_all(&profiles).expect("restore profiles root");
    let retry = supervisor.session_next().expect("retry succeeds");
    assert_eq!(retry["cleanupPaths"], serde_json::json!([]));
    assert_eq!(retry["cleanupRequired"], serde_json::json!(true));
    supervisor.session_cleanup_done().expect("ack clears");
    assert!(!CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker cleared"));
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn partial_cleanup_after_restart_lists_only_the_remaining_paths() {
    let (mut supervisor, root) = temp_supervisor_with("clrpart", true);
    set_marker(&root);
    let gone = supervisor.ctx.derived.profiles_root.join("gone");
    let keep = supervisor.ctx.derived.backup_root.join("keep");
    std::fs::create_dir_all(&gone).expect("profile tree");
    std::fs::create_dir_all(&keep).expect("backup tree");
    let first = supervisor.session_next().expect("first cleanup delivery");
    assert_eq!(first["cleanupRequired"], serde_json::json!(true));
    let listed: Vec<String> = first["cleanupPaths"]
        .as_array()
        .expect("paths")
        .iter()
        .map(|value| value.as_str().expect("path").to_string())
        .collect();
    assert!(listed.contains(&gone.to_string_lossy().to_string()));
    assert!(listed.contains(&keep.to_string_lossy().to_string()));
    std::fs::remove_dir_all(&gone).expect("partial deletion");
    drop(supervisor);

    let mut reopened = supervisor_at(&root, "clrpart");
    let second = reopened.session_next().expect("remaining cleanup delivery");
    assert_eq!(second["cleanupRequired"], serde_json::json!(true));
    assert_eq!(
        second["cleanupPaths"],
        serde_json::json!([keep.to_string_lossy()])
    );
    assert!(CleanupDelivery::pending_wipe_set(&reopened.ctx.derived).expect("marker still set"));
    reopened.session_cleanup_done().expect("ack clears");
    assert!(!CleanupDelivery::pending_wipe_set(&reopened.ctx.derived).expect("marker cleared"));
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn child_exit_under_the_marker_requires_cleanup_even_with_empty_roots() {
    let (mut supervisor, root) = temp_supervisor_with("clrexit", true);
    set_marker(&root);
    supervisor.session.live = live_authority_for(&Route::Chooser, 5151, NONCE);
    supervisor.session.ready_nonce = Some(NONCE.to_string());
    let exited = supervisor
        .session_child_exited(exit_report(5151, 0, None, true, false))
        .expect("child exit");
    assert_eq!(exited["cleanupPaths"], serde_json::json!([]));
    assert_eq!(exited["cleanupRequired"], serde_json::json!(true));
    assert!(CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker still set"));
    supervisor.session_cleanup_done().expect("ack clears");
    assert!(!CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker cleared"));
    assert_eq!(
        supervisor
            .session_cleanup_done()
            .expect("duplicate ack is idempotent"),
        serde_json::json!({"cleared": true})
    );
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
fn admin_id(supervisor: &Supervisor) -> String {
    supervisor
        .ctx
        .derived
        .profiles
        .iter()
        .find(|profile| profile.role == "admin")
        .map(|profile| profile.id.clone())
        .expect("admin profile")
}

#[cfg(target_os = "linux")]
fn create_user_and_tree(supervisor: &mut Supervisor, name: &str) -> (String, PathBuf) {
    let now = "2026-12-01T00:00:00Z";
    let mut device =
        crate::device::Device::open(&supervisor.ctx.derived.device_db_path()).expect("device");
    let user = device
        .create_user(name, "cat", Some("123456"), now)
        .expect("create user");
    let tree = supervisor.ctx.derived.profiles_root.join(&user.id);
    std::fs::create_dir_all(&tree).expect("profile tree");
    std::fs::write(tree.join("save"), b"data").expect("profile file");
    drop(device);
    supervisor.refresh().expect("refresh after create");
    (user.id, tree)
}

#[cfg(target_os = "linux")]
fn queue_delete(supervisor: &mut Supervisor, user_id: &str) {
    let admin = admin_id(supervisor);
    let now = "2026-12-01T00:00:01Z";
    let mut device =
        crate::device::Device::open(&supervisor.ctx.derived.device_db_path()).expect("device");
    device
        .delete_user(&admin, user_id, now)
        .expect("queue delete");
    drop(device);
    supervisor.refresh().expect("refresh after delete");
}

#[cfg(target_os = "linux")]
fn pending_ids(supervisor: &Supervisor) -> Vec<i64> {
    crate::device::Device::open(&supervisor.ctx.derived.device_db_path())
        .expect("device")
        .pending_profile_cleanups()
        .expect("pending")
        .into_iter()
        .map(|cleanup| cleanup.id)
        .collect()
}

#[cfg(target_os = "linux")]
#[test]
fn persisted_profile_cleanup_is_redelivered_after_restart_until_acknowledged() {
    let (mut supervisor, root) = temp_supervisor_with("cleanup-persist", true);
    seed_admin(&mut supervisor);
    let (user_id, tree) = create_user_and_tree(&mut supervisor, "Deleted");
    queue_delete(&mut supervisor, &user_id);
    let ids = pending_ids(&supervisor);
    assert_eq!(ids.len(), 1);
    let first = plan_route(&mut supervisor, Route::Chooser);
    assert_eq!(first["cleanupRequired"], serde_json::json!(true));
    assert_eq!(
        first["cleanupPaths"],
        serde_json::json!([tree.to_string_lossy()])
    );
    assert_eq!(pending_ids(&supervisor), ids);
    std::fs::remove_dir_all(&tree).expect("remove before acknowledgement");
    drop(supervisor);

    let mut reopened = supervisor_at(&root, "cleanup-persist");
    assert_eq!(pending_ids(&reopened), ids);
    reopened.session.next_route = Some(Route::Chooser);
    let second = reopened.session_next().expect("redelivery");
    assert_eq!(second["cleanupRequired"], serde_json::json!(true));
    assert_eq!(
        second["cleanupPaths"],
        serde_json::json!([tree.to_string_lossy()])
    );
    assert_eq!(
        reopened
            .session_cleanup_done()
            .expect("acknowledge the batch"),
        serde_json::json!({"cleared": true})
    );
    assert!(pending_ids(&reopened).is_empty());
    assert_eq!(
        reopened
            .session_cleanup_done()
            .expect("duplicate acknowledgement is idempotent"),
        serde_json::json!({"cleared": true})
    );
    assert!(pending_ids(&reopened).is_empty());
    reopened.session.next_route = Some(Route::Chooser);
    let next = reopened.session_next().expect("next plan");
    assert_eq!(next["cleanupPaths"], serde_json::json!([]));
    assert_eq!(next["cleanupRequired"], serde_json::json!(false));
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn cleanup_acknowledgement_deletes_only_the_delivered_batch_and_preserves_later_deletions() {
    let (mut supervisor, root) = temp_supervisor_with("cleanup-batch", true);
    seed_admin(&mut supervisor);
    let (first_id, first_tree) = create_user_and_tree(&mut supervisor, "First");
    queue_delete(&mut supervisor, &first_id);
    let first_batch = pending_ids(&supervisor);
    assert_eq!(first_batch.len(), 1);
    let first = plan_route(&mut supervisor, Route::Chooser);
    assert_eq!(
        first["cleanupPaths"],
        serde_json::json!([first_tree.to_string_lossy()])
    );
    assert_eq!(first["cleanupRequired"], serde_json::json!(true));

    let (second_id, second_tree) = create_user_and_tree(&mut supervisor, "Second");
    queue_delete(&mut supervisor, &second_id);
    let both = pending_ids(&supervisor);
    assert_eq!(both.len(), 2);
    assert_eq!(both[0], first_batch[0]);

    supervisor
        .session_cleanup_done()
        .expect("acknowledge the delivered batch");
    assert_eq!(
        pending_ids(&supervisor),
        vec![both[1]],
        "the later deletion must stay queued"
    );
    let second = plan_route(&mut supervisor, Route::Chooser);
    assert_eq!(
        second["cleanupPaths"],
        serde_json::json!([second_tree.to_string_lossy()])
    );
    assert_eq!(second["cleanupRequired"], serde_json::json!(true));
    supervisor
        .session_cleanup_done()
        .expect("acknowledge the second batch");
    assert!(pending_ids(&supervisor).is_empty());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn stale_cleanup_never_delivers_an_active_or_recreated_profile() {
    let (mut supervisor, root) = temp_supervisor_with("cleanup-active", true);
    seed_admin(&mut supervisor);
    let (user_id, tree) = create_user_and_tree(&mut supervisor, "Recreated");
    let connection =
        rusqlite::Connection::open(supervisor.ctx.derived.device_db_path()).expect("raw");
    connection
        .execute(
            "INSERT INTO pending_profile_cleanups (profile_id, created_at) VALUES (?1, 'stale')",
            rusqlite::params![user_id],
        )
        .expect("stale active row");
    drop(connection);
    let delivery = plan_route(&mut supervisor, Route::Chooser);
    assert_eq!(
        delivery["cleanupPaths"],
        serde_json::json!([]),
        "an active profile must not be delivered for cleanup"
    );
    assert_eq!(delivery["cleanupRequired"], serde_json::json!(false));
    assert!(tree.exists());

    queue_delete(&mut supervisor, &user_id);
    let connection =
        rusqlite::Connection::open(supervisor.ctx.derived.device_db_path()).expect("raw");
    connection
        .execute(
            "INSERT INTO users (id, display_name, avatar_id, role, passcode_hash,
                                require_for_login, require_for_kiosk, must_set_password, created_at)
             VALUES (?1, 'Recreated', 'cat', 'user', NULL, 0, 0, 0, ?2)",
            rusqlite::params![user_id, "2026-12-02T00:00:00Z"],
        )
        .expect("recreate the profile row");
    drop(connection);
    supervisor.refresh().expect("refresh recreated profile");
    let after = plan_route(&mut supervisor, Route::Chooser);
    assert_eq!(after["cleanupPaths"], serde_json::json!([]));
    assert_eq!(after["cleanupRequired"], serde_json::json!(false));
    assert!(tree.exists());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn invalid_cleanup_identifiers_are_acknowledged_without_escaping_the_profiles_root() {
    let (mut supervisor, root) = temp_supervisor_with("cleanup-invalid", true);
    seed_admin(&mut supervisor);
    let profiles = supervisor.ctx.derived.profiles_root.clone();
    let outside = profiles.parent().expect("parent").join("outside");
    std::fs::write(&outside, b"keep").expect("outside sentinel");
    let connection =
        rusqlite::Connection::open(supervisor.ctx.derived.device_db_path()).expect("raw");
    for id in [
        "../outside",
        "aaaaaaaa-aaaa-1aaa-8aaa-aaaaaaaaaaaa",
        "/etc/passwd",
    ] {
        connection
            .execute(
                "INSERT INTO pending_profile_cleanups (profile_id, created_at) VALUES (?1, 'bad')",
                rusqlite::params![id],
            )
            .expect("invalid cleanup row");
    }
    drop(connection);
    let delivery = plan_route(&mut supervisor, Route::Chooser);
    assert_eq!(delivery["cleanupPaths"], serde_json::json!([]));
    assert_eq!(delivery["cleanupRequired"], serde_json::json!(true));
    assert!(outside.exists());
    supervisor
        .session_cleanup_done()
        .expect("acknowledge invalid rows");
    assert!(pending_ids(&supervisor).is_empty());
    assert!(outside.exists());
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn factory_reset_with_pending_profile_cleanups_wipes_through_the_marker() {
    let (mut supervisor, root) = temp_supervisor_with("cleanup-factory", true);
    seed_admin(&mut supervisor);
    let (user_id, tree) = create_user_and_tree(&mut supervisor, "Pending");
    queue_delete(&mut supervisor, &user_id);
    assert_eq!(pending_ids(&supervisor).len(), 1);
    let database = supervisor.ctx.derived.device_db_path();
    let seeds = supervisor.ctx.derived.seed_defaults.clone();
    crate::device::Device::reset_to_factory(
        &database,
        &seeds,
        "2026-12-01T00:00:02Z",
        Some("factory-reset"),
    )
    .expect("factory reset");
    supervisor.refresh().expect("refresh factory view");
    assert!(pending_ids(&supervisor).is_empty());
    let next = supervisor.session_next().expect("marker delivery");
    assert!(next["route"].is_null());
    assert_eq!(next["cleanupRequired"], serde_json::json!(true));
    let listed: Vec<String> = next["cleanupPaths"]
        .as_array()
        .expect("paths")
        .iter()
        .map(|value| value.as_str().expect("path").to_string())
        .collect();
    assert!(listed.contains(&tree.to_string_lossy().to_string()));
    supervisor
        .session_cleanup_done()
        .expect("acknowledge factory cleanup");
    assert!(!CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker"));
    let onboarding = supervisor.session_next().expect("onboarding");
    assert_eq!(
        onboarding["route"],
        serde_json::json!({"kind": "onboarding"})
    );
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_turnover_clears_session_replay_ids_but_keeps_last_request_id() {
    let (mut supervisor, root) = temp_supervisor_with("replay-turnover", true);
    seed_admin(&mut supervisor);
    let first = plan_route(&mut supervisor, Route::Chooser);
    let nonce_a = first["sessionNonce"].as_str().expect("nonce").to_string();
    let rpc_id = "11111111111111111111111111111111";
    assert_eq!(
        supervisor.replay.as_rpc_mut().accept(&nonce_a, rpc_id),
        crate::rpc::RequestReplay::Fresh
    );
    assert_eq!(
        supervisor.replay.as_rpc().check(&nonce_a, rpc_id),
        crate::rpc::RequestReplay::Duplicate
    );
    let durable = "22222222222222222222222222222222";
    supervisor.replay.as_rpc_mut().mark_last_request_id(durable);
    runner::RunnerHost::runner_disconnected(&mut supervisor);
    assert_eq!(
        supervisor.replay.as_rpc().check(&nonce_a, rpc_id),
        crate::rpc::RequestReplay::Fresh
    );
    assert_eq!(
        supervisor.replay.as_rpc().check(&nonce_a, durable),
        crate::rpc::RequestReplay::Duplicate
    );
    let second = plan_route(&mut supervisor, Route::Chooser);
    let nonce_b = second["sessionNonce"].as_str().expect("nonce").to_string();
    assert_ne!(nonce_a, nonce_b);
    assert_eq!(
        supervisor.replay.as_rpc_mut().accept(&nonce_b, rpc_id),
        crate::rpc::RequestReplay::Fresh
    );
    assert_eq!(
        supervisor.replay.as_rpc_mut().accept(&nonce_b, durable),
        crate::rpc::RequestReplay::Duplicate
    );
    assert_eq!(
        supervisor.replay.as_rpc().check(&nonce_a, rpc_id),
        crate::rpc::RequestReplay::Fresh
    );
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn startup_loads_durable_last_request_id_into_replay_history() {
    let (mut supervisor, root) = temp_supervisor_with("replay-startup", true);
    seed_admin(&mut supervisor);
    let durable = "abcdefabcdefabcdefabcdefabcdefab";
    protocol::write_state(
        &supervisor.ctx.session_root,
        "chooser",
        None,
        None,
        None,
        Some(durable),
        &supervisor.boot_id,
    )
    .expect("write durable state");
    drop(supervisor);
    let mut reopened = supervisor_at(&root, "replay-startup");
    assert_eq!(reopened.replay.last_request_id(), Some(durable));
    assert_eq!(
        reopened.replay.as_rpc().check("any-nonce", durable),
        crate::rpc::RequestReplay::Duplicate
    );
    let next = plan_route(&mut reopened, Route::Chooser);
    let nonce = next["sessionNonce"].as_str().expect("nonce");
    assert_eq!(
        reopened.replay.as_rpc_mut().accept(nonce, durable),
        crate::rpc::RequestReplay::Duplicate
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn accepted_switch_keeps_durable_last_request_id_rejected_after_restart() {
    let (mut supervisor, root) = temp_supervisor_with("replay-switch-restart", true);
    seed_admin(&mut supervisor);
    let admin = admin_id(&supervisor);
    let (user_id, _tree) = create_user_and_tree(&mut supervisor, "Target");
    let nonce = live_child(&mut supervisor, Route::Profile(admin.clone()), 5401, true);
    let request_id = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";
    let request = switch_request(&nonce, &admin, &user_id, request_id);
    let exited = supervisor
        .session_child_exited(exit_report(
            5401,
            protocol::SWITCH_EXIT,
            Some(request),
            true,
            false,
        ))
        .expect("accepted switch");
    assert_eq!(
        exited["route"],
        serde_json::json!({"kind": "profile", "profileId": user_id})
    );
    let state = protocol::read_state(&supervisor.ctx.session_root)
        .expect("state")
        .expect("switching state");
    assert_eq!(state.last_request_id.as_deref(), Some(request_id));
    drop(supervisor);

    let mut reopened = supervisor_at(&root, "replay-switch-restart");
    assert_eq!(reopened.replay.last_request_id(), Some(request_id));
    let target_nonce = live_child(&mut reopened, Route::Profile(user_id.clone()), 5402, true);
    let replay = switch_request(&target_nonce, &user_id, &admin, request_id);
    let refused = reopened
        .session_child_exited(exit_report(
            5402,
            protocol::SWITCH_EXIT,
            Some(replay),
            true,
            false,
        ))
        .expect("duplicate switch is refused as a rejected transition");
    assert_eq!(refused["quit"], serde_json::json!(true));
    assert_eq!(refused["exitCode"], serde_json::json!(70));
    assert!(refused["route"].is_null());
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn runner_disconnect_after_child_started_revokes_live_authority_and_keeps_deferred_cleanup() {
    let (mut supervisor, root) = temp_supervisor("disconnect-live");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    supervisor.trust.session_cgroup = Some(SESSION_CGROUP.to_string());
    let value = plan_route(&mut supervisor, Route::Profile(id.clone()));
    let nonce = value["sessionNonce"].as_str().expect("nonce").to_string();
    start_child(&mut supervisor, 6101, &nonce, &id, SESSION_CGROUP).expect("started");
    supervisor.session_child_ready(6101, &nonce).expect("ready");
    assert_eq!(supervisor.session.live.pid, Some(6101));
    let deferred = supervisor.ctx.derived.runtime_root.join("guest");
    supervisor
        .cleanup
        .queue(std::slice::from_ref(&deferred))
        .expect("queue cleanup");

    runner::RunnerHost::runner_disconnected(&mut supervisor);

    assert_eq!(supervisor.session.live, rpc::LiveAuthority::default());
    assert!(supervisor.session.plan.is_none());
    assert!(supervisor.session.backstop.is_none());
    assert!(supervisor.session.ready_nonce.is_none());
    assert_eq!(supervisor.cleanup.deferred, vec![deferred]);
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn late_child_ready_after_backstop_expiry_is_refused_and_schedules_recovery() {
    let (mut supervisor, root) = temp_supervisor("ready-late");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    supervisor.trust.session_cgroup = Some(SESSION_CGROUP.to_string());
    let value = plan_route(&mut supervisor, Route::Profile(id.clone()));
    let nonce = value["sessionNonce"].as_str().expect("nonce").to_string();
    start_child(&mut supervisor, 6201, &nonce, &id, SESSION_CGROUP).expect("started");
    assert!(runner::RunnerHost::next_deadline(&supervisor).is_some());

    runner::RunnerHost::deadline_expired(&mut supervisor, std::time::Instant::now());

    assert_eq!(supervisor.session.live, rpc::LiveAuthority::default());
    assert!(runner::RunnerHost::next_deadline(&supervisor).is_none());
    assert!(supervisor.session.plan.is_none());
    assert!(supervisor.session.ready_nonce.is_none());
    assert_eq!(supervisor.session.startup_attempt, 1);
    assert_eq!(
        supervisor.session.next_route,
        Some(Route::Profile(id.clone()))
    );
    let error = supervisor
        .session_child_ready(6201, &nonce)
        .expect_err("late ready");
    assert_eq!(error.0, "the runner child does not match the live session");
    assert!(protocol::read_last(&supervisor.ctx.session_root)
        .expect("last")
        .is_none());
    let state = protocol::read_state(&supervisor.ctx.session_root)
        .expect("state")
        .expect("starting state");
    assert_eq!(state.phase, "starting");

    let recovered = supervisor.session_next().expect("recovery plan");
    assert_eq!(recovered["route"], route_json(&Route::Profile(id)));
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn stale_child_events_after_relaunch_are_refused_without_disturbing_the_live_child() {
    let (mut supervisor, root) = temp_supervisor("stale-child");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    let old_nonce = live_child(&mut supervisor, Route::Profile(id.clone()), 6301, true);
    runner::RunnerHost::runner_disconnected(&mut supervisor);
    let next = plan_route(&mut supervisor, Route::Profile(id.clone()));
    let new_nonce = next["sessionNonce"].as_str().expect("nonce").to_string();
    start_child(&mut supervisor, 6302, &new_nonce, &id, SESSION_CGROUP).expect("relaunch");
    assert_eq!(supervisor.session.live.pid, Some(6302));
    assert!(supervisor.session.ready_nonce.is_none());

    let stale_ready = supervisor
        .session_child_ready(6301, &old_nonce)
        .expect_err("stale pid ready");
    assert_eq!(
        stale_ready.0,
        "the runner child does not match the live session"
    );
    let stale_exit = supervisor
        .session_child_exited(exit_report(6301, 0, None, true, false))
        .expect_err("stale pid exit");
    assert_eq!(
        stale_exit.0,
        "the runner child does not match the live session"
    );
    let stale_nonce = supervisor
        .session_child_ready(6302, &old_nonce)
        .expect_err("stale nonce ready");
    assert_eq!(
        stale_nonce.0,
        "the runner child does not match the live session"
    );
    assert_eq!(supervisor.session.live.pid, Some(6302));
    assert_eq!(
        supervisor.session.live.nonce.as_deref(),
        Some(new_nonce.as_str())
    );
    assert!(supervisor.session.ready_nonce.is_none());
    let state = protocol::read_state(&supervisor.ctx.session_root)
        .expect("state")
        .expect("starting state");
    assert_eq!(state.phase, "starting");

    let ready = supervisor
        .session_child_ready(6302, &new_nonce)
        .expect("current child ready");
    assert_eq!(ready["phase"], "running");
    assert_eq!(
        supervisor.session.ready_nonce.as_deref(),
        Some(new_nonce.as_str())
    );
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn cleanup_acknowledgement_waits_for_delivery_then_clears_marker_and_profile_cleanup() {
    let (mut supervisor, root) = temp_supervisor_with("cleanup-ack-lifecycle", true);
    seed_admin(&mut supervisor);
    set_marker(&root);
    let (user_id, tree) = create_user_and_tree(&mut supervisor, "Deleted");
    queue_delete(&mut supervisor, &user_id);
    let deferred = supervisor.ctx.derived.runtime_root.join("deferred-ack");
    supervisor
        .cleanup
        .queue(std::slice::from_ref(&deferred))
        .expect("queue deferred cleanup");

    assert_eq!(
        supervisor
            .session_cleanup_done()
            .expect("premature acknowledgement"),
        serde_json::json!({"cleared": true})
    );
    assert!(CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker"));
    assert_eq!(pending_ids(&supervisor).len(), 1);
    assert_eq!(supervisor.cleanup.deferred, vec![deferred.clone()]);

    let delivery = supervisor.session_next().expect("delivery");
    assert_eq!(delivery["cleanupRequired"], serde_json::json!(true));
    let listed: Vec<String> = delivery["cleanupPaths"]
        .as_array()
        .expect("cleanup paths")
        .iter()
        .map(|value| value.as_str().expect("path").to_string())
        .collect();
    assert!(listed.contains(&tree.to_string_lossy().to_string()));
    assert!(listed.contains(&deferred.to_string_lossy().to_string()));

    assert_eq!(
        supervisor
            .session_cleanup_done()
            .expect("acknowledge delivery"),
        serde_json::json!({"cleared": true})
    );
    assert!(!CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker cleared"));
    assert!(pending_ids(&supervisor).is_empty());
    assert!(supervisor.cleanup.deferred.is_empty());
    assert_eq!(
        supervisor
            .session_cleanup_done()
            .expect("idempotent acknowledgement"),
        serde_json::json!({"cleared": true})
    );
    assert!(!CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker cleared"));
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
fn plan_with_display(
    tag: &str,
    source: crate::display::fakes::FakeDrm,
    route: impl Fn(&Supervisor) -> Route,
) -> (serde_json::Value, std::path::PathBuf) {
    let (mut supervisor, root) = temp_supervisor(tag);
    seed_admin(&mut supervisor);
    supervisor.display = Box::new(crate::display::fakes::live(
        crate::display::DisplayConfig::default(),
        source,
    ));
    let route = route(&supervisor);
    (plan_route(&mut supervisor, route), root)
}

#[cfg(target_os = "linux")]
fn first_profile(supervisor: &Supervisor) -> Route {
    Route::Profile(supervisor.ctx.derived.profiles[0].id.clone())
}

#[cfg(target_os = "linux")]
#[test]
fn session_next_carries_the_effective_display_for_every_route() {
    use crate::display::fakes::{monitor, FakeDrm};
    type RouteSelector = fn(&Supervisor) -> Route;
    let routes: [(&str, RouteSelector); 3] = [
        ("profile", first_profile),
        ("chooser", |_| Route::Chooser),
        ("onboarding", |_| Route::Onboarding),
    ];
    for (name, route) in routes {
        let (value, root) = plan_with_display(
            &format!("next-display-{name}"),
            FakeDrm(Ok(vec![monitor()])),
            route,
        );
        assert_eq!(
            value["displayEnv"],
            serde_json::json!({
                "NITROPIE_DISPLAY_CARD": "/dev/dri/card1",
                "NITROPIE_DISPLAY_OUTPUT": "HDMI-A-1",
                "NITROPIE_DISPLAY_INDEX": "0",
                "NITROPIE_DISPLAY_WIDTH": "1920",
                "NITROPIE_DISPLAY_HEIGHT": "1080",
                "NITROPIE_DISPLAY_REFRESH_HZ": "60",
                "NITROPIE_DISPLAY_MODE": "1920x1080@60",
            }),
            "{name}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn session_next_still_plans_a_session_without_a_connected_output() {
    use crate::display::fakes::FakeDrm;
    let (value, root) =
        plan_with_display("next-display-none", FakeDrm(Ok(Vec::new())), first_profile);
    assert_eq!(value["route"]["kind"], "profile");
    assert!(value["sessionNonce"].is_string());
    assert!(value["displayEnv"].is_null());
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn session_next_still_plans_a_session_when_the_display_backend_fails() {
    use crate::display::fakes::FakeDrm;
    let (value, root) = plan_with_display(
        "next-display-error",
        FakeDrm(Err("no DRM card".to_string())),
        first_profile,
    );
    assert_eq!(value["route"]["kind"], "profile");
    assert!(value["sessionNonce"].is_string());
    assert!(value["displayEnv"].is_null());
    let _ = std::fs::remove_dir_all(&root);
}
