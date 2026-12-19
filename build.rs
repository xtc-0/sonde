//! Build script: Cargo compiles and runs it before compiling the crate.
//!
//! It talks to Cargo by printing `cargo::` lines to stdout. Files it generates
//! belong in OUT_DIR (env::var("OUT_DIR")), never in src/.

use std::{env, fs};
use std::path::{PathBuf, Path};
use libbpf_rs::Linker;
use libbpf_cargo::SkeletonBuilder;

const BPF_DIR: &str = "src/bpf";

const BPF_GROUPS: &[&str] = &["network", "process"];

// const CLANG_ARGS: &[&str] = &["-I", BPF_DIR, "-Wall"];
const CLANG_ARGS: [&str; 3] = ["-I", BPF_DIR, "-Wall"];

const NETWORK_OBJ: &str = "network.bpf.o";

const NETWORK_SKEL: &str = "network.skel.rs";

fn bpf_sources(group: &str) -> Vec<PathBuf> {
    let dir = Path::new(BPF_DIR).join(group);
    let mut sources: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().ends_with(".bpf.c"))
        .collect();
    sources.sort(); // read_dir lists files in no fixed order
    sources
}


fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let network_obj  = out_dir.join(NETWORK_OBJ);
    let network_skel = out_dir.join(NETWORK_SKEL);

    let srcs = bpf_sources(BPF_GROUPS[0]);
    let objs: Vec<PathBuf> = srcs.iter().map(
        |src| out_dir.join(src.file_name().unwrap().to_string_lossy().replace(".bpf.c", ".bpf.o"))
    ).collect();


    for (src, obj) in srcs.iter().zip(&objs) {
        SkeletonBuilder::new()
            .source(src)
            .obj(obj)
            .clang_args(CLANG_ARGS)
            .build()?;
    }


    let mut linker = Linker::new(&network_obj)?;
    for obj in &objs { linker.add_file(obj)?; }
    linker.link()?;

    SkeletonBuilder::new().obj(&network_obj).generate(&network_skel)?;

    // Run again only when these files change. Without any rerun-if-changed
    // line, Cargo reruns it whenever any file in the package changes.
    println!("cargo::rerun-if-changed={BPF_DIR}");
    Ok(())
}
