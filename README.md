# behavioural-analysis-app

Implementing a bpf based app that monitors the intereaction

## Layout

- `src/bpf/`: the BPF programs (C), compiled by `build.rs`
- `src/main.rs`: loads the programs, attaches them, polls the ring buffers
- `src/tc.rs`: attaching `SEC("tc")` programs to an interface
- `src/handlers/`: one ring buffer callback per event type

## Build and run

Needs clang, libelf and zlib (`clang libelf-dev zlib1g-dev` on Debian).

```sh
cargo build
cargo run -- wlp5s0    # runs through sudo (see .cargo/config.toml)
```

After a kernel upgrade, regenerate the kernel types:

```sh
bpftool btf dump file /sys/kernel/btf/vmlinux format c > src/bpf/vmlinux.h
```
