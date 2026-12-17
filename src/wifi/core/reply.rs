use super::{
    is_authentication_failure, is_disconnected_state, is_in_progress_state, Core, Effect, Phase,
    ReplyValue, Step, Token, ADD_NETWORK_FAILED_MESSAGE, AUTH_FAILURE_MESSAGE, CONNECT_TIMEOUT,
    NETWORK_INTERFACE,
};
use crate::wifi::state::WifiState;

impl Core {
    pub(super) fn handle_reply(&mut self, token: Token, result: Result<ReplyValue, String>) {
        if token.step == Step::AddNetwork {
            self.handle_add_network_reply(token, result);
            return;
        }
        if self.is_stale(&token) {
            return;
        }

        let failed = result.is_err();
        let error = match &result {
            Err(error) => error.clone(),
            Ok(_) => String::new(),
        };

        match token.step {
            Step::Interfaces => match result {
                Err(error) => self.set_error(&error),
                Ok(ReplyValue::Interfaces(paths)) => self.handle_interfaces_reply(&paths),
                Ok(_) => {}
            },
            Step::Ifname => {
                if let Ok(ReplyValue::Ifname(ifname)) = result {
                    self.handle_ifname_reply(&ifname, &token.path);
                }
            }
            Step::InterfaceProperties => {
                if let Ok(ReplyValue::Properties(properties)) = result {
                    self.handle_interface_properties(&properties);
                }
            }
            Step::BssProperties => {
                if let Ok(ReplyValue::Properties(properties)) = result {
                    self.apply_bss(&token.path, &properties);
                    self.sync_active_connection();
                    self.publish();
                }
            }
            Step::NetworkProperties => {
                if let Ok(ReplyValue::Properties(properties)) = result {
                    self.apply_network(&token.path, &properties);
                    self.sync_active_connection();
                    self.publish();
                }
            }
            Step::Scan => {
                if failed {
                    self.set_error(&error);
                }
            }
            Step::AutoScan => {
                if failed {
                    self.log(
                        "wifi-auto-scan",
                        format!("the automatic scan after power-on was rejected: {error}"),
                    );
                }
            }
            Step::SelectNetwork => self.handle_select_network_reply(failed, &error),
            Step::DisconnectOld => self.handle_disconnect_old_reply(failed, &error),
            Step::CurrentNetwork => self.handle_current_network_reply(failed, result),
            Step::FinalizeNetworks => self.handle_finalize_networks_reply(failed, &error, result),
            Step::FinalizeNetworkProperties => {
                if let Ok(ReplyValue::Properties(properties)) = result {
                    self.apply_network(&token.path, &properties);
                }
                self.finalize_pending.retain(|path| path != &token.path);
                if self.finalize_pending.is_empty() {
                    self.build_finalize_ops_from_live_paths();
                }
            }
            Step::Finalize => {
                if failed {
                    self.log(
                        "wifi-finalize",
                        format!("a finalization call failed: {error}"),
                    );
                }
                self.finalize_index += 1;
                self.start_next_finalize_op();
            }
            Step::RemoveNetworkForForget => {
                if failed {
                    self.forget.error = error;
                }
                self.remove_next_for_forget();
            }
            Step::SaveConfigForForget => {
                if failed {
                    self.forget.error = error;
                }
                self.finish_forget();
            }
            Step::Quiet => {
                if failed {
                    self.log("wifi-cleanup", format!("a cleanup call failed: {error}"));
                }
            }
            Step::Disconnect => self.handle_disconnect_reply(failed, &error),
            Step::AddNetwork => unreachable!("AddNetwork is handled above"),
        }
    }

    fn handle_add_network_reply(&mut self, token: Token, result: Result<ReplyValue, String>) {
        match result {
            Err(error) => {
                if !self.is_stale(&token) {
                    self.fail_attempt(&error);
                }
            }
            Ok(ReplyValue::ObjectPath(path)) if !path.is_empty() => {
                if self.is_stale(&token) || !self.attempt.active {
                    self.call_remove_network_quiet(&path);
                    return;
                }
                self.attempt.created_network_path = path.clone();
                self.attempt.target_network_path = path.clone();
                self.attempt.phase = Phase::Selecting;
                self.select_network(&path);
            }
            Ok(_) => {
                if !self.is_stale(&token) {
                    self.fail_attempt(ADD_NETWORK_FAILED_MESSAGE);
                }
            }
        }
    }

    fn handle_select_network_reply(&mut self, failed: bool, error: &str) {
        if failed {
            self.fail_attempt(error);
            return;
        }
        self.attempt.phase = Phase::WaitingAuth;
        self.attempt.saw_target_progress = false;

        let target_current = !self.attempt.target_network_path.is_empty()
            && self.current_network_path == self.attempt.target_network_path;
        if target_current || is_in_progress_state(&self.interface_state) {
            self.attempt.saw_target_progress = true;
        }

        if self.interface_state == "completed" {
            if target_current {
                self.begin_finalizing();
            } else {
                self.request_current_network();
            }
            return;
        }

        if is_disconnected_state(&self.interface_state)
            && is_authentication_failure(self.last_disconnect_reason)
        {
            self.fail_attempt(AUTH_FAILURE_MESSAGE);
            return;
        }

        self.effects.push(Effect::SetConnectTimer(CONNECT_TIMEOUT));
    }

    fn handle_disconnect_old_reply(&mut self, failed: bool, error: &str) {
        if failed && error != WifiState::describe_error("fi.w1.wpa_supplicant1.NotConnected", "") {
            self.log(
                "wifi-disconnect-old",
                format!("Disconnect before switching failed: {error}"),
            );
        }
        self.attempt.disconnect_done = true;
        self.maybe_advance_after_disconnect(false);
    }

    fn handle_current_network_reply(&mut self, failed: bool, result: Result<ReplyValue, String>) {
        self.attempt.current_network_in_flight = false;
        if failed {
            return;
        }
        if let Ok(ReplyValue::CurrentNetwork(path)) = result {
            if path.is_empty() || path == "/" {
                return;
            }
            self.current_network_path = path;
            if self.attempt.active
                && self.attempt.phase == Phase::WaitingAuth
                && self.current_network_path == self.attempt.target_network_path
            {
                self.attempt.saw_target_progress = true;
                if self.interface_state == "completed" {
                    self.begin_finalizing();
                }
            }
            self.sync_active_connection();
            self.publish();
        }
    }

    fn handle_finalize_networks_reply(
        &mut self,
        failed: bool,
        error: &str,
        result: Result<ReplyValue, String>,
    ) {
        if failed {
            self.log(
                "wifi-finalize",
                format!("could not read the live network list: {error}"),
            );
            self.build_finalize_ops_from_state();
            return;
        }
        let Ok(ReplyValue::NetworkPaths(paths)) = result else {
            self.build_finalize_ops_from_state();
            return;
        };
        self.finalize_paths = paths;
        self.finalize_pending.clear();
        for path in self.finalize_paths.clone() {
            if !self.state.ssid_for_network_path(&path).is_empty() {
                continue;
            }
            self.finalize_pending.push(path.clone());
            self.request_object_properties(
                &path,
                NETWORK_INTERFACE,
                Step::FinalizeNetworkProperties,
            );
        }
        if self.finalize_pending.is_empty() {
            self.build_finalize_ops_from_live_paths();
        }
    }

    fn handle_disconnect_reply(&mut self, failed: bool, error: &str) {
        if failed {
            self.set_error(error);
            return;
        }
        for network in self.networks.values() {
            self.state.clear_pending(&network.ssid.clone());
        }
        self.state.set_last_error("", &[], false);
        self.publish();
    }
}
