use crate::error::Refusal;
use crate::rpc;

pub(super) struct ReplayHistory {
    inner: rpc::RequestHistory,
}

impl ReplayHistory {
    pub(super) fn new() -> Self {
        Self {
            inner: rpc::RequestHistory::new(),
        }
    }

    pub(super) fn adopt_last_request_id(&mut self, request_id: Option<String>) {
        self.inner.adopt_last_request_id(request_id);
    }

    pub(super) fn last_request_id(&self) -> Option<&str> {
        self.inner.last_request_id()
    }

    pub(super) fn begin_session(&mut self, nonce: &str) {
        self.inner.begin_session(nonce);
    }

    pub(super) fn end_session(&mut self) {
        self.inner.end_session();
    }

    pub(super) fn as_rpc(&self) -> &rpc::RequestHistory {
        &self.inner
    }

    pub(super) fn as_rpc_mut(&mut self) -> &mut rpc::RequestHistory {
        &mut self.inner
    }

    pub(super) fn record_request(
        &mut self,
        nonce: &str,
        request_id: &str,
        duplicate: &str,
    ) -> Result<(), Refusal> {
        match self.inner.accept(nonce, request_id) {
            rpc::RequestReplay::Fresh => {}
            rpc::RequestReplay::Duplicate => return Err(Refusal(duplicate.to_string())),
            rpc::RequestReplay::Full => {
                return Err(Refusal(
                    "session request history is full; restart the session to accept new requests"
                        .to_string(),
                ))
            }
        }
        self.inner.mark_last_request_id(request_id);
        Ok(())
    }
}
