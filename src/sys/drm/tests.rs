use super::*;

/// What the kernel would say about one connector.
#[derive(Clone)]
struct FakeConnector {
    connector_type: u32,
    connector_type_id: u32,
    connection: u32,
    modes: Vec<ModeInfo>,
}

fn timing(clock: u32, hdisplay: u16, vdisplay: u16, preferred: bool) -> ModeInfo {
    ModeInfo {
        clock,
        hdisplay,
        vdisplay,
        htotal: hdisplay + 280,
        vtotal: vdisplay + 45,
        kind: if preferred {
            DRM_MODE_TYPE_PREFERRED
        } else {
            0
        },
        ..ModeInfo::default()
    }
}

/// Fills user buffers like the kernel: counts are always reported, buffers are
/// written only when they are large enough.
struct FakeKernel {
    connectors: Vec<FakeConnector>,
    /// Report one more entry than the caller's buffer holds on every filling
    /// call, as if the list changed again after each retry.
    always_larger: bool,
    fill_calls: usize,
    plug_connector: Option<FakeConnector>,
    plug_mode: Option<ModeInfo>,
    /// Fails the call with this 1-based number.
    fail_on_call: Option<(usize, io::ErrorKind)>,
    calls: usize,
}

impl FakeKernel {
    fn new(connectors: Vec<FakeConnector>) -> Self {
        Self {
            connectors,
            always_larger: false,
            fill_calls: 0,
            plug_connector: None,
            plug_mode: None,
            fail_on_call: None,
            calls: 0,
        }
    }

    fn check_failure(&mut self) -> io::Result<()> {
        self.calls += 1;
        match self.fail_on_call {
            Some((call, kind)) if call == self.calls => Err(io::Error::from(kind)),
            _ => Ok(()),
        }
    }
}

impl DrmIo for FakeKernel {
    fn get_resources(&mut self, res: &mut CardResArg) -> io::Result<()> {
        self.check_failure()?;
        let res = &mut res.0;
        if res.count_connectors > 0 {
            if let Some(connector) = self.plug_connector.take() {
                self.connectors.push(connector);
            }
        }
        let mut actual = self.connectors.len();
        if self.always_larger && res.count_connectors > 0 {
            actual = actual.max(res.count_connectors as usize + 1);
        }
        if res.connector_id_ptr != 0 && res.count_connectors as usize >= actual {
            for index in 0..actual {
                unsafe {
                    (res.connector_id_ptr as *mut u32)
                        .add(index)
                        .write(index as u32 + 100)
                };
            }
        }
        if res.count_connectors > 0 {
            self.fill_calls += 1;
        }
        res.count_connectors = actual as u32;
        Ok(())
    }

    fn get_connector(&mut self, conn: &mut GetConnectorArg) -> io::Result<()> {
        self.check_failure()?;
        let conn = &mut conn.0;
        let index = conn.connector_id as usize - 100;
        if conn.count_modes > 0 {
            if let Some(info) = self.plug_mode.take() {
                self.connectors[index].modes.push(info);
            }
        }
        let source = self.connectors[index].clone();
        let mut actual = source.modes.len();
        if self.always_larger && conn.count_modes > 0 {
            actual = actual.max(conn.count_modes as usize + 1);
        }
        if conn.modes_ptr != 0 && conn.count_modes as usize >= actual {
            for (position, info) in source.modes.iter().enumerate() {
                unsafe { (conn.modes_ptr as *mut ModeInfo).add(position).write(*info) };
            }
        }
        conn.count_modes = actual as u32;
        conn.connector_type = source.connector_type;
        conn.connector_type_id = source.connector_type_id;
        conn.connection = source.connection;
        Ok(())
    }
}

fn hdmi() -> FakeConnector {
    FakeConnector {
        connector_type: 11,
        connector_type_id: 1,
        connection: DRM_MODE_CONNECTED,
        modes: vec![
            timing(148_500, 1920, 1080, true),
            timing(74_250, 1280, 720, false),
        ],
    }
}

#[test]
fn ioctl_numbers_match_the_kernel_headers() {
    assert_eq!(DRM_IOCTL_MODE_GETRESOURCES, 0xC040_64A0);
    assert_eq!(DRM_IOCTL_MODE_GETCONNECTOR, 0xC050_64A7);
}

#[test]
fn reads_every_connector_with_its_modes_and_flags() {
    let disconnected = FakeConnector {
        connector_type: 10,
        connector_type_id: 2,
        connection: 2,
        modes: Vec::new(),
    };
    let mut kernel = FakeKernel::new(vec![hdmi(), disconnected]);
    let connectors = enumerate(&mut kernel).expect("enumerate");
    assert_eq!(connectors.len(), 2);
    assert_eq!(connectors[0].connector_type, 11);
    assert_eq!(connectors[0].connector_type_id, 1);
    assert!(connectors[0].connected);
    assert_eq!(connectors[0].modes.len(), 2);
    assert_eq!(connectors[0].modes[0].hdisplay, 1920);
    assert_eq!(connectors[0].modes[0].clock, 148_500);
    assert!(connectors[0].modes[0].preferred);
    assert!(!connectors[0].modes[1].preferred);
    assert!(!connectors[1].connected);
    assert!(connectors[1].modes.is_empty());
}

#[test]
fn a_card_without_connectors_is_an_empty_list() {
    let mut kernel = FakeKernel::new(Vec::new());
    assert!(enumerate(&mut kernel).expect("enumerate").is_empty());
}

#[test]
fn a_connector_plugged_between_the_calls_is_read_on_the_retry() {
    let mut kernel = FakeKernel::new(vec![hdmi()]);
    kernel.plug_connector = Some(FakeConnector {
        connector_type: 10,
        connector_type_id: 1,
        connection: DRM_MODE_CONNECTED,
        modes: vec![timing(148_500, 1920, 1080, true)],
    });
    let connectors = enumerate(&mut kernel).expect("enumerate");
    assert_eq!(connectors.len(), 2, "the retry sees the new connector");
    assert_eq!(connectors[1].connector_type, 10);
    assert_eq!(kernel.fill_calls, 2, "the first fill was too small");
}

#[test]
fn a_mode_added_between_the_calls_is_read_on_the_retry() {
    let mut kernel = FakeKernel::new(vec![hdmi()]);
    kernel.plug_mode = Some(timing(25_175, 640, 480, false));
    let connector = connector(&mut kernel, 100).expect("connector");
    assert_eq!(connector.modes.len(), 3, "the retry sees the new mode");
    assert_eq!(connector.modes[2].hdisplay, 640);
}

#[test]
fn a_connector_list_that_never_settles_is_an_error() {
    let mut kernel = FakeKernel::new(vec![hdmi()]);
    kernel.always_larger = true;
    let err = connector_ids(&mut kernel).expect_err("the list keeps growing");
    assert!(err.to_string().contains("kept changing"), "{err}");
}

#[test]
fn a_mode_list_that_never_settles_is_an_error() {
    let mut kernel = FakeKernel::new(vec![hdmi()]);
    kernel.always_larger = true;
    let err = connector(&mut kernel, 100).expect_err("the modes keep growing");
    assert!(err.to_string().contains("kept changing"), "{err}");
}

#[test]
fn an_implausible_count_is_refused_before_allocating() {
    struct Corrupt;
    impl DrmIo for Corrupt {
        fn get_resources(&mut self, res: &mut CardResArg) -> io::Result<()> {
            res.0.count_connectors = u32::MAX;
            Ok(())
        }
        fn get_connector(&mut self, _conn: &mut GetConnectorArg) -> io::Result<()> {
            unreachable!("the resources call fails first")
        }
    }
    let err = enumerate(&mut Corrupt).expect_err("corrupt count");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn an_ioctl_error_is_returned_whichever_call_fails() {
    for call in 1..=4 {
        for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::NotFound] {
            let mut kernel = FakeKernel::new(vec![hdmi()]);
            kernel.fail_on_call = Some((call, kind));
            let err = enumerate(&mut kernel).expect_err("the ioctl fails");
            assert_eq!(err.kind(), kind, "call {call}");
        }
    }
}

#[test]
fn reading_a_missing_card_is_an_error() {
    let err = read_connectors(Path::new("/nonexistent/dri/card9")).expect_err("no such card");
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
}
