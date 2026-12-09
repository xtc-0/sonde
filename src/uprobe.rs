//! Attach `SEC("uprobe")` / `SEC("uretprobe")` programs to a function in a
//! binary or shared library.
//!
//! ```ignore
//! use crate::uprobe::{attach_uprobe, attach_uretprobe};
//!
//! // Like the C macros: attach skel.progs.<prog> to <func> and store the link
//! // in skel.links.<prog>. Evaluates to Result<()>.
//! attach_uprobe!(skel, NSPR_LIB, -1, PR_Write, uprobe_pr_write_entry)?;
//! attach_uretprobe!(skel, NSPR_LIB, -1, PR_Write, uprobe_pr_write_exit)?;
//!
//! // Or keep the Link yourself:
//! let link = uprobe::attach_entry(&skel.progs.uprobe_pr_write_entry, NSPR_LIB, -1, "PR_Write")?;
//! ```
//!
//! pid: -1 traces every process that runs the binary, 0 only this process,
//! N only process N.
//!
//! Unlike TC filters, uprobes belong to this process: each one is removed
//! when its Link is dropped, and in any case when the process exits.

// Nothing attaches uprobes yet: no uprobe program is in BPF_SOURCES (build.rs).
#![allow(dead_code, unused_macros, unused_imports)]

use std::path::Path;

use anyhow::{Context, Result};
use libbpf_rs::{Link, ProgramMut, UprobeOpts};

fn attach(prog: &ProgramMut, binary: &Path, pid: i32, func: &str, retprobe: bool) -> Result<Link> {
    let opts = UprobeOpts {
        func_name: Some(func.to_owned()),
        retprobe,
        ..Default::default()
    };
    prog.attach_uprobe_with_opts(pid, binary, 0, opts)
        .with_context(|| {
            format!(
                "failed to attach {} to {func} {} in {}",
                prog.name().to_string_lossy(),
                if retprobe { "return" } else { "entry" },
                binary.display()
            )
        })
}

/// Attach `prog` to the entry of `func` in `binary`. `func` may be
/// library-qualified, e.g. "PR_Write@NSPR_4.0".
pub fn attach_entry(
    prog: &ProgramMut,
    binary: impl AsRef<Path>,
    pid: i32,
    func: &str,
) -> Result<Link> {
    attach(prog, binary.as_ref(), pid, func, false)
}

/// Attach `prog` to the return of `func` in `binary`.
pub fn attach_return(
    prog: &ProgramMut,
    binary: impl AsRef<Path>,
    pid: i32,
    func: &str,
) -> Result<Link> {
    attach(prog, binary.as_ref(), pid, func, true)
}

/// `attach_uprobe!(skel, path, pid, func, prog)`: attach `skel.progs.prog` to
/// the entry of `func` and store the link in `skel.links.prog`.
macro_rules! attach_uprobe {
    ($skel:expr, $path:expr, $pid:expr, $func:ident, $prog:ident) => {{
        let skel = &mut $skel;
        $crate::uprobe::attach_entry(&skel.progs.$prog, $path, $pid, stringify!($func))
            .map(|link| skel.links.$prog = Some(link))
    }};
}

/// `attach_uretprobe!(skel, path, pid, func, prog)`: attach `skel.progs.prog`
/// to the return of `func` and store the link in `skel.links.prog`.
macro_rules! attach_uretprobe {
    ($skel:expr, $path:expr, $pid:expr, $func:ident, $prog:ident) => {{
        let skel = &mut $skel;
        $crate::uprobe::attach_return(&skel.progs.$prog, $path, $pid, stringify!($func))
            .map(|link| skel.links.$prog = Some(link))
    }};
}

// Makes the macros importable by path: `use crate::uprobe::attach_uprobe;`.
pub(crate) use {attach_uprobe, attach_uretprobe};
