//! Read-only DRM enumeration over the two kernel mode-setting ioctls
//! `DRM_IOCTL_MODE_GETRESOURCES` and `DRM_IOCTL_MODE_GETCONNECTOR`.
//!
//! Neither ioctl needs DRM master: a non-master `GETCONNECTOR` with a zero mode
//! count is demoted by the kernel to a read-only probe. The card is opened
//! read-only, so the daemon user needs read access to `/dev/dri/card*` and
//! nothing more. The structs mirror `include/uapi/drm/drm_mode.h`.
//!
//! Everything but the single `ioctl(2)` call compiles on every platform, so
//! the buffer-sizing loops run in the unit tests against a fake [`DrmIo`].

use std::io;
use std::mem::size_of;
use std::os::unix::io::RawFd;
use std::path::Path;

const DRM_IOCTL_BASE: u64 = b'd' as u64;
const DRM_MODE_CONNECTED: u32 = 1;
const DRM_MODE_TYPE_PREFERRED: u32 = 1 << 3;
/// How often a count that grew between the sizing call and the filling call is
/// retried before the enumeration gives up.
const MAX_ATTEMPTS: usize = 4;
/// A sanity bound on kernel-reported counts, so a corrupt reply cannot make the
/// daemon allocate without limit.
const MAX_COUNT: u32 = 4096;

/// `_IOWR(DRM_IOCTL_BASE, nr, T)` as the Linux generic ioctl encoding.
const fn iowr(nr: u64, size: usize) -> u64 {
    (3u64 << 30) | ((size as u64) << 16) | (DRM_IOCTL_BASE << 8) | nr
}

#[repr(C)]
#[derive(Default)]
struct CardRes {
    fb_id_ptr: u64,
    crtc_id_ptr: u64,
    connector_id_ptr: u64,
    encoder_id_ptr: u64,
    count_fbs: u32,
    count_crtcs: u32,
    count_connectors: u32,
    count_encoders: u32,
    min_width: u32,
    max_width: u32,
    min_height: u32,
    max_height: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct ModeInfo {
    clock: u32,
    hdisplay: u16,
    hsync_start: u16,
    hsync_end: u16,
    htotal: u16,
    hskew: u16,
    vdisplay: u16,
    vsync_start: u16,
    vsync_end: u16,
    vtotal: u16,
    vscan: u16,
    vrefresh: u32,
    flags: u32,
    kind: u32,
    name: [u8; 32],
}

#[repr(C)]
#[derive(Default)]
struct GetConnector {
    encoders_ptr: u64,
    modes_ptr: u64,
    props_ptr: u64,
    prop_values_ptr: u64,
    count_modes: u32,
    count_props: u32,
    count_encoders: u32,
    encoder_id: u32,
    connector_id: u32,
    connector_type: u32,
    connector_type_id: u32,
    connection: u32,
    mm_width: u32,
    mm_height: u32,
    subpixel: u32,
    pad: u32,
}

const _: () = assert!(size_of::<CardRes>() == 64);
const _: () = assert!(size_of::<ModeInfo>() == 68);
const _: () = assert!(size_of::<GetConnector>() == 80);

const DRM_IOCTL_MODE_GETRESOURCES: u64 = iowr(0xA0, size_of::<CardRes>());
const DRM_IOCTL_MODE_GETCONNECTOR: u64 = iowr(0xA7, size_of::<GetConnector>());

/// One timing of a connector as the kernel reports it. The vertical refresh is
/// computed by the caller from `clock`, `htotal`, `vtotal` and `vscan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawMode {
    /// Pixel clock in kHz.
    pub clock: u32,
    pub hdisplay: u16,
    pub vdisplay: u16,
    pub htotal: u16,
    pub vtotal: u16,
    pub vscan: u16,
    pub flags: u32,
    pub preferred: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawConnector {
    pub connector_type: u32,
    pub connector_type_id: u32,
    pub connected: bool,
    pub modes: Vec<RawMode>,
}

/// The two ioctls, behind a seam so the sizing loops are testable.
pub(crate) trait DrmIo {
    fn get_resources(&mut self, res: &mut CardResArg) -> io::Result<()>;
    fn get_connector(&mut self, conn: &mut GetConnectorArg) -> io::Result<()>;
}

/// Opaque request arguments for [`DrmIo`]; the layout stays private to this
/// module, the fake in the tests reaches the fields through the module.
pub(crate) struct CardResArg(CardRes);
pub(crate) struct GetConnectorArg(GetConnector);

struct CardFd(RawFd);

impl Drop for CardFd {
    fn drop(&mut self) {
        super::close(self.0);
    }
}

impl DrmIo for CardFd {
    fn get_resources(&mut self, res: &mut CardResArg) -> io::Result<()> {
        ioctl(self.0, DRM_IOCTL_MODE_GETRESOURCES, &mut res.0)
    }

    fn get_connector(&mut self, conn: &mut GetConnectorArg) -> io::Result<()> {
        ioctl(self.0, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn.0)
    }
}

/// Issues one DRM ioctl, retrying on `EINTR`.
///
/// Safety invariant: `arg` is a live `#[repr(C)]` struct whose layout and size
/// are the ones encoded in `request`. The kernel reads and writes only those
/// bytes plus the user buffers whose addresses and capacities the caller
/// placed in the struct and keeps alive across the call.
#[cfg(target_os = "linux")]
fn ioctl<T>(fd: RawFd, request: u64, arg: &mut T) -> io::Result<()> {
    loop {
        let result = unsafe { libc::ioctl(fd, request as libc::Ioctl, arg as *mut T) };
        if result >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn ioctl<T>(_fd: RawFd, _request: u64, _arg: &mut T) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "DRM mode-setting ioctls need Linux",
    ))
}

/// Reads every connector of one KMS card without taking DRM master.
pub(crate) fn read_connectors(card: &Path) -> io::Result<Vec<RawConnector>> {
    let fd = CardFd(super::open_read_follow(card)?);
    enumerate(&mut { fd })
}

fn bounded(count: u32, what: &str) -> io::Result<usize> {
    if count > MAX_COUNT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the kernel reported {count} {what}"),
        ));
    }
    Ok(count as usize)
}

fn enumerate(io: &mut dyn DrmIo) -> io::Result<Vec<RawConnector>> {
    let mut ids = connector_ids(io)?;
    let mut connectors = Vec::with_capacity(ids.len());
    for id in ids.drain(..) {
        connectors.push(connector(io, id)?);
    }
    Ok(connectors)
}

fn connector_ids(io: &mut dyn DrmIo) -> io::Result<Vec<u32>> {
    let mut capacity = {
        let mut sizing = CardResArg(CardRes::default());
        io.get_resources(&mut sizing)?;
        bounded(sizing.0.count_connectors, "connectors")?
    };
    for _ in 0..MAX_ATTEMPTS {
        let mut ids = vec![0u32; capacity];
        let mut request = CardResArg(CardRes {
            connector_id_ptr: ids.as_mut_ptr() as u64,
            count_connectors: capacity as u32,
            ..CardRes::default()
        });
        io.get_resources(&mut request)?;
        let reported = bounded(request.0.count_connectors, "connectors")?;
        if reported <= capacity {
            ids.truncate(reported);
            return Ok(ids);
        }
        capacity = reported;
    }
    Err(io::Error::other(
        "the connector list kept changing while it was read",
    ))
}

/// Reads one connector. The first call, with a zero mode count, only sizes the
/// buffer; for a non-master caller the kernel demotes the probe it triggers to
/// a read-only one.
fn connector(io: &mut dyn DrmIo, id: u32) -> io::Result<RawConnector> {
    let mut sizing = GetConnectorArg(GetConnector {
        connector_id: id,
        ..GetConnector::default()
    });
    io.get_connector(&mut sizing)?;
    let mut capacity = bounded(sizing.0.count_modes, "modes")?;
    for _ in 0..MAX_ATTEMPTS {
        let mut modes = vec![ModeInfo::default(); capacity];
        let mut request = GetConnectorArg(GetConnector {
            connector_id: id,
            modes_ptr: modes.as_mut_ptr() as u64,
            count_modes: capacity as u32,
            ..GetConnector::default()
        });
        io.get_connector(&mut request)?;
        let reported = bounded(request.0.count_modes, "modes")?;
        if reported <= capacity {
            modes.truncate(reported);
            return Ok(RawConnector {
                connector_type: request.0.connector_type,
                connector_type_id: request.0.connector_type_id,
                connected: request.0.connection == DRM_MODE_CONNECTED,
                modes: modes.iter().map(raw_mode).collect(),
            });
        }
        capacity = reported;
    }
    Err(io::Error::other(format!(
        "the mode list of connector {id} kept changing while it was read"
    )))
}

fn raw_mode(info: &ModeInfo) -> RawMode {
    RawMode {
        clock: info.clock,
        hdisplay: info.hdisplay,
        vdisplay: info.vdisplay,
        htotal: info.htotal,
        vtotal: info.vtotal,
        vscan: info.vscan,
        flags: info.flags,
        preferred: info.kind & DRM_MODE_TYPE_PREFERRED != 0,
    }
}

#[cfg(test)]
mod tests;
