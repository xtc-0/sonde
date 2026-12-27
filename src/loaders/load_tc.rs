use std::ffi::CString; // C strings, for if_nametoindex
use std::io; // <errno.h>: io::Error::last_os_error()
use std::os::fd::AsFd; // the program's fd, for TcHookBuilder

use anyhow::{Context, Result};
use libbpf_rs::{ErrorKind, Program, TcAttachPoint, TcHook, TcHookBuilder}; // <bpf/libbpf.h>
use libc::if_nametoindex; // <net/if.h>

/// Identify our filters on the interface: a filter left behind by a crashed run
/// is replaced, and another program's filters aren't.
const TC_FILTER_PRIORITY: u32 = 1;
const TC_FILTER_HANDLE: u32 = 0x50de;

/// Attaches `prog` to `ifname` in direction `dir` (`TC_INGRESS` or `TC_EGRESS`).
/// The filter stays on the interface after the program exits: keep the returned
/// hook and pass it to `tc_detach()` before exiting.
pub fn tc_attach(prog: &Program, ifname: &str, dir: TcAttachPoint) -> Result<TcHook> {
    let c_ifname = CString::new(ifname).context("interface name contains a zero byte")?;
    // SAFETY: c_ifname is a valid C string for the whole call.
    let ifindex = match unsafe { if_nametoindex(c_ifname.as_ptr()) } {
        0 => {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("interface '{ifname}' not found"));
        }
        id => id as i32,
    };

    let mut hook = TcHookBuilder::new(prog.as_fd())
        .ifindex(ifindex)
        .replace(true)
        .handle(TC_FILTER_HANDLE)
        .priority(TC_FILTER_PRIORITY)
        .hook(dir);

    // The clsact qdisc is what TC filters hang on. Already having one is fine.
    hook.create()
        .with_context(|| format!("failed to create the clsact qdisc on {ifname}"))?;
    hook.attach()
        .with_context(|| format!("failed to attach the TC program to {ifname}"))?;

    Ok(hook)
}

/// Removes the filter `tc_attach()` installed. A filter that is already gone
/// counts as success. The clsact qdisc is left in place: others may use it, and
/// an empty one is harmless.
pub fn tc_detach(mut hook: TcHook) -> Result<()> {
    match hook.detach() {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            Err(e).context("failed to detach the TC program")
        }
        _ => Ok(()),
    }
}
