//! Loads the network BPF programs and attaches all of them.

use std::mem::MaybeUninit;

use anyhow::{Context, Result};
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, OpenObject, TC_EGRESS, TC_INGRESS, TcHook};

use super::load_tc::{tc_attach, tc_detach};
use super::load_uprobe::uprobe_attach;
use crate::network::{NetworkSkel, NetworkSkelBuilder};

const NSPR: &str = "/usr/lib/x86_64-linux-gnu/libnspr4.so";
const OPENSSL: &str = "/usr/lib/x86_64-linux-gnu/libssl.so.3";
const GNUTLS: &str = "/usr/lib/x86_64-linux-gnu/libgnutls.so.30";

/// The loaded programs. They stay attached until this is dropped.
pub struct Network<'obj> {
    pub skel: NetworkSkel<'obj>,
    /// The fentry, fexit, tracepoint and uprobe programs: each is detached when
    /// its link is dropped.
    links: Vec<Link>,
    /// TC filters outlive the program, so `drop` below detaches them.
    tc_hooks: Vec<TcHook>,
}

impl Drop for Network<'_> {
    fn drop(&mut self) {
        for hook in self.tc_hooks.drain(..) {
            if let Err(e) = tc_detach(hook) {
                eprintln!("{e:#}");
            }
        }
    }
}

/// Loads the programs into the kernel and attaches them, TC on `ifname`.
/// `object` is the memory libbpf keeps its state in: the caller owns it because
/// it must outlive the returned value.
pub fn load_network<'obj>(
    object: &'obj mut MaybeUninit<OpenObject>,
    ifname: &str,
) -> Result<Network<'obj>> {
    let skel = NetworkSkelBuilder::default()
        .open(object)?
        .load()
        .context("failed to load the BPF programs (are you root?)")?;

    // If anything below fails, dropping this detaches what was attached so far.
    let mut network = Network { skel, links: Vec::new(), tc_hooks: Vec::new() };
    let progs = &network.skel.progs;

    // The kernel hooks that give TLS events and packets their connection id.
    // Their section names say where they attach.
    for prog in [
        &progs.trace_connect,
        &progs.trace_accept,
        &progs.trace_close,
        &progs.on_tcp_sendmsg,
        &progs.on_tcp_recvmsg,
    ] {
        let link = prog.attach().with_context(|| format!("failed to attach {:?}", prog.name()))?;
        network.links.push(link);
    }

    // Library, function, program for its entry, program for its return.
    for (lib, func, entry, ret) in [
        (NSPR, "PR_Write", &progs.uprobe_prwrite_traffic, &progs.uretprobe_prwrite_traffic),
        (NSPR, "PR_Read", &progs.uprobe_prread_traffic, &progs.uretprobe_prread_traffic),
        (OPENSSL, "SSL_write", &progs.uprobe_ssl_write, &progs.uretprobe_ssl_write),
        (OPENSSL, "SSL_read", &progs.uprobe_ssl_read, &progs.uretprobe_ssl_read),
        (GNUTLS, "gnutls_record_send", &progs.uprobe_gnutls_send, &progs.uretprobe_gnutls_send),
        (GNUTLS, "gnutls_record_recv", &progs.uprobe_gnutls_recv, &progs.uretprobe_gnutls_recv),
    ] {
        for (prog, retprobe) in [(entry, false), (ret, true)] {
            match uprobe_attach(prog, lib, func, retprobe) {
                Ok(link) => network.links.push(link),
                // The library may not be installed: go on with the others.
                Err(e) => eprintln!("skipped: {e:#}"),
            }
        }
    }

    network.tc_hooks.push(tc_attach(&progs.trace_egress, ifname, TC_EGRESS)?);
    network.tc_hooks.push(tc_attach(&progs.trace_ingress, ifname, TC_INGRESS)?);

    Ok(network)
}
