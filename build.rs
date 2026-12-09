//! Builds the BPF programs and generates their Rust skeleton.
//!
//! Each source in BPF_SOURCES is compiled to its own object, the objects are
//! linked into one (what `bpftool gen object` does), and the skeleton is
//! generated from that object: `network.skel.rs` in OUT_DIR, included by
//! src/main.rs. The skeleton is named after the linked object (network.bpf.o),
//! so its types are NetworkSkelBuilder, NetworkSkel and so on.

use std::env;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use libbpf_cargo::SkeletonBuilder;
use libbpf_rs::Linker;

/// Include root of the BPF code: "vmlinux.h", "events/events_net.h".
const BPF_DIR: &str = "src/bpf";

/// Programs linked into the skeleton, relative to BPF_DIR. Maps shared
/// between files are declared `__attribute__((weak))` in a header; across this
/// list, every strong map definition and the LICENSE section must appear once.
const BPF_SOURCES: &[&str] = &["network/tc_monitor.bpf.c"];

fn main() -> Result<()> {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").context("OUT_DIR not set")?);

    let mut objs = Vec::with_capacity(BPF_SOURCES.len());
    for src in BPF_SOURCES {
        let src = Path::new(BPF_DIR).join(src);
        let name = src
            .file_name()
            .and_then(|n| n.to_str())
            .context("bad source name")?;
        let obj = out_dir.join(name.replace(".bpf.c", ".bpf.o"));

        // Adds -g -O2 -target bpf -D__TARGET_ARCH_<arch> and the libbpf headers.
        SkeletonBuilder::new()
            .source(&src)
            .obj(&obj)
            .clang_args(["-I", BPF_DIR, "-Wall"])
            .build()?;
        objs.push(obj);
    }

    let linked = out_dir.join("network.bpf.o");
    let mut linker = Linker::new(&linked)?;
    for obj in &objs {
        linker.add_file(obj)?;
    }
    linker.link().context("failed to link the BPF objects")?;

    SkeletonBuilder::new()
        .obj(&linked)
        .generate(out_dir.join("network.skel.rs"))?;

    // A directory is scanned recursively: any change to a source or header
    // under src/bpf rebuilds the BPF side.
    println!("cargo:rerun-if-changed={BPF_DIR}");
    Ok(())
}
