# sonde

An eBPF network monitor for Linux. It captures packets at TC and the
plaintext of TLS writes made through NSS (`PR_Write`, used by Firefox), and
tags both with the socket cookie, so userspace can match each piece of
plaintext to the packets that carried it.

## How it works

- `tc_monitor.bpf.c`: TC ingress and egress programs send every packet to
  the `rb` ring buffer. Egress packets carry their socket cookie and TCP
  sequence number; all packets carry a timestamp.
- `tls_plaintext.bpf.c`, `tls_sock.bpf.c`: uprobes on `PR_Write` and fentry
  on `tcp_sendmsg` send each write's plaintext, socket cookie and TCP
  sequence number to the `events` ring buffer.
- `sock_cookie.bpf.c`: keeps a connection tuple to cookie map, filled at
  connect and accept and emptied at close.

## Layout

- `src/bpf/network/`: the BPF programs and their shared headers
- `src/bpf/libbpf/`: C helpers for attaching TC programs and uprobes
- `src/bpf/vmlinux.h`: the kernel's types
- `build.rs`: compiles every `*.bpf.c` in `src/bpf/network`, links them into
  one object and generates its Rust skeleton, `network.skel.rs`, in `OUT_DIR`
- `src/main.rs`: the userspace program, being rebuilt (a stub for now)

## Build

Needs Rust 1.85 or later, clang, libelf and zlib (`clang libelf-dev
zlib1g-dev` on Debian).

```sh
cargo build
```

Loading the programs needs root and a kernel with BTF
(`/sys/kernel/btf/vmlinux`). After a kernel upgrade, regenerate the kernel
types:

```sh
bpftool btf dump file /sys/kernel/btf/vmlinux format c > src/bpf/vmlinux.h
```
