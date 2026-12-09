//! Attach `SEC("tc")` programs to an interface through a clsact qdisc.
//!
//! ```ignore
//! let _egress = tc::attach(&skel.progs.trace_egress, "eth0", TC_EGRESS)?;
//! // detached when `_egress` is dropped
//! ```
//!
//! Each program is installed as a filter with priority TC_FILTER_PRIORITY and
//! a handle derived from its name, so:
//!   - detaching removes only that program's filter, never other filters on
//!     the hook;
//!   - a filter left behind by a crashed run is replaced on restart, not
//!     duplicated.
//!
//! TC filters are not tied to the process lifetime: a filter that is not
//! detached stays on the interface after the program exits (a crash, or
//! SIGKILL, skips the detach). The clsact qdisc itself is left in place (an
//! empty clsact is harmless).

use std::ffi::CString;
use std::io;
use std::os::fd::AsFd;

use anyhow::{Context, Result};
use libbpf_rs::{ErrorKind, Program, TC_EGRESS, TC_INGRESS, TcAttachPoint, TcHook, TcHookBuilder};

pub const TC_FILTER_PRIORITY: u32 = 1;

fn direction_str(dir: TcAttachPoint) -> &'static str {
    match dir {
        TC_INGRESS => "ingress",
        TC_EGRESS => "egress",
        _ => "unknown direction",
    }
}

/// Stable, non-zero filter handle for a program name (32-bit FNV-1a).
fn filter_handle(prog_name: &str) -> u32 {
    let h = prog_name.bytes().fold(2166136261u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(16777619)
    });
    if h == 0 { 1 } else { h }
}

/// Interface index, or the OS error (ENODEV when there is no such interface).
fn ifindex(ifname: &str) -> io::Result<i32> {
    let name = CString::new(ifname).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: `name` is a valid NUL-terminated string for the whole call.
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        idx => Ok(idx as i32),
    }
}

/// A filter installed by [`attach`]. Dropping it detaches the filter.
pub struct TcFilter {
    hook: TcHook,
    prog_name: String,
    ifname: String,
    dir: TcAttachPoint,
}

/// Attach `prog` to `ifname` in direction `dir` (TC_INGRESS or TC_EGRESS).
pub fn attach(prog: &Program, ifname: &str, dir: TcAttachPoint) -> Result<TcFilter> {
    let prog_name = prog.name().to_string_lossy().into_owned();
    let ifindex = ifindex(ifname).with_context(|| format!("tc: interface '{ifname}' not found"))?;

    let mut hook = TcHookBuilder::new(prog.as_fd())
        .ifindex(ifindex)
        .replace(true)
        .handle(filter_handle(&prog_name))
        .priority(TC_FILTER_PRIORITY)
        .hook(dir);

    // An existing clsact qdisc counts as success.
    hook.create()
        .with_context(|| format!("tc: failed to create clsact qdisc on {ifname}"))?;
    hook.attach().with_context(|| {
        format!(
            "tc: failed to attach {prog_name} to {ifname} {}",
            direction_str(dir)
        )
    })?;

    Ok(TcFilter {
        hook,
        prog_name,
        ifname: ifname.to_owned(),
        dir,
    })
}

impl Drop for TcFilter {
    /// Remove the filter. A filter or interface that is already gone counts as
    /// success. Uses only ifindex/handle/priority, so it works after the
    /// skeleton has been destroyed.
    fn drop(&mut self) {
        if ifindex(&self.ifname).is_err() {
            return;
        }
        match self.hook.detach() {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => eprintln!(
                "tc: failed to detach {} from {} {}: {e}",
                self.prog_name,
                self.ifname,
                direction_str(self.dir)
            ),
        }
    }
}
