use std::path::Path;

use anyhow::{Context, Result};
use libbpf_rs::{Link, ProgramMut, UprobeOpts};

/// Attaches `prog` to the function `func` of the library or binary at `path`,
/// in every process that uses it, including ones started later.
/// `retprobe`: false runs it when `func` is called (`SEC("uprobe")`), true when
/// it returns (`SEC("uretprobe")`).
/// The probe is removed when the returned link is dropped, so keep it for as
/// long as you capture. No detach function is needed.
pub fn uprobe_attach(
    prog: &ProgramMut,
    path: impl AsRef<Path>,
    func: &str,
    retprobe: bool,
) -> Result<Link> {
    let path = path.as_ref();
    let opts = UprobeOpts {
        func_name: Some(func.to_owned()),
        retprobe,
        ..Default::default()
    };
    // -1: every process. 0: the offset inside func, so its first instruction.
    prog.attach_uprobe_with_opts(-1, path, 0, opts)
        .with_context(|| format!("failed to attach to {func} in {}", path.display()))
}
