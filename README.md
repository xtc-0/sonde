# sonde

An eBPF network monitor for Linux. It captures TCP packets at TC and the
plaintext that programs send and receive over TLS, and tags both with the same
connection id, so userspace can match each piece of plaintext to the packets
that carried it.

## Status

Work in progress.

- [x] Capture packets in both directions, with connection id and sequence number
- [x] Capture TLS plaintext from NSS, OpenSSL and GnuTLS
- [x] Load and attach the programs
- [x] Queue packets and TLS events per connection and direction, and match one
      TLS event to its packets
- [ ] Read the ring buffers in `main`, run the matching and print the results

The code builds, but capturing hasn't been tested end to end yet.

## How it works

In the kernel:

- `tc_monitor.bpf.c`: TC ingress and egress programs send every packet to the
  `rb` ring buffer, with a timestamp. TCP packets also carry their sequence
  number and connection id. An outgoing packet's id is its socket cookie. An
  incoming packet has no socket yet, so its cookie is looked up by its
  addresses and ports; if that fails, those are its id.
- `tls_plaintext.bpf.c`: uprobes on the TLS libraries' read and write functions
  send the plaintext to the `events` ring buffer.
- `tls_sock.bpf.c`: fentry on `tcp_sendmsg` and `tcp_recvmsg` finds the socket
  behind each TLS call, and with it the connection id and sequence number.
- `sock_cookie.bpf.c`: keeps the map from addresses and ports to cookie, filled
  at connect and accept and emptied at close.

| Library | Write | Read |
|---|---|---|
| NSS/NSPR (Firefox) | `PR_Write` | `PR_Read` |
| OpenSSL | `SSL_write` | `SSL_read` |
| GnuTLS | `gnutls_record_send` | `gnutls_record_recv` |

In userspace, `handle_plaintext.rs` sorts both kinds of records by connection
and direction. A TLS event's bytes run from its sequence number to that of the
next event, and the packets overlapping that range are the ones that carried it.

## Limitations

- TCP only: no QUIC, so no HTTP/3.
- Interfaces without an Ethernet header (WireGuard, `tun` VPNs) aren't supported.
- TLS libraries built into a program (Chrome, Go, rustls) aren't captured.
- Plaintext is cut at 16 KB per call and packets at 1522 bytes.

## Layout

- `src/main.rs`: starts the capture and waits for Ctrl-C
- `src/loaders/`: loads the programs and attaches them (TC, uprobes, the rest)
- `src/handles/`: the ring buffer callbacks and the matching
- `src/bpf/network/`: the BPF programs and their shared headers
- `src/bpf/libbpf/`: C helpers for attaching TC programs and uprobes, not used
  by the Rust code
- `src/bpf/vmlinux.h`: the kernel's types
- `build.rs`: compiles every `*.bpf.c` in `src/bpf/network`, links them into
  one object and generates its Rust skeleton, `network.skel.rs`, in `OUT_DIR`

## Build

Needs Rust 1.85 or later, clang, libelf and zlib (`clang libelf-dev
zlib1g-dev` on Debian).

```sh
cargo build
```

After a kernel upgrade, regenerate the kernel types:

```sh
bpftool btf dump file /sys/kernel/btf/vmlinux format c > src/bpf/vmlinux.h
```

## Run

```sh
sudo ./target/debug/sonde
```

It attaches everything and waits; Ctrl-C detaches and exits. It needs root and
a kernel with BTF (`/sys/kernel/btf/vmlinux`). The network interface
(`wlp5s0`, in `src/main.rs`) and the library paths (Debian x86_64, in
`src/loaders/load_network.rs`) are hard-coded: change them to match your
system. A library that isn't installed is skipped.
