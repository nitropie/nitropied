use super::Route;
use crate::rpc;
use std::time::Instant;

#[derive(Clone)]
pub(super) struct IssuedPlan {
    pub(super) route: Route,
    pub(super) nonce: String,
    pub(super) source: String,
    pub(super) issued_at: String,
}

pub(super) struct SessionLifecycle {
    pub(super) plan: Option<IssuedPlan>,
    pub(super) next_route: Option<Route>,
    pub(super) pending_switch: bool,
    pub(super) startup_attempt: usize,
    pub(super) backstop: Option<Instant>,
    pub(super) ready_nonce: Option<String>,
    /// The identity of the child that is running now. Mutations over the
    /// socket are authorized only for this pid, nonce and source.
    pub(super) live: rpc::LiveAuthority,
}

impl SessionLifecycle {
    pub(super) fn new() -> Self {
        Self {
            plan: None,
            next_route: None,
            pending_switch: false,
            startup_attempt: 0,
            backstop: None,
            ready_nonce: None,
            live: rpc::LiveAuthority::default(),
        }
    }

    pub(super) fn has_live_child(&self) -> bool {
        self.live.pid.is_some()
    }

    pub(super) fn begin_plan(&mut self, plan: IssuedPlan) {
        self.plan = Some(plan);
        self.ready_nonce = None;
    }

    pub(super) fn clear_plan(&mut self) {
        self.plan = None;
    }

    pub(super) fn clear_issue_failure(&mut self) {
        self.next_route = None;
        self.pending_switch = false;
    }

    pub(super) fn clear_for_runner(&mut self) {
        self.plan = None;
        self.backstop = None;
        self.ready_nonce = None;
    }
}
