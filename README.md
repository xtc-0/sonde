# sonde

An eBPF based behavioural analysis tool for Linux. Now focused on
capturing plaintext network traffic
## Status

Work in progress.

- [x] Capture packets in both directions, with connection id and sequence number
- [x] Capture TLS plaintext from NSS, OpenSSL and GnuTLS
- [x] Load and attach the programs
- [x] Queue packets and TLS events per connection and direction, and match one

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


## Limitations

- TCP only: no QUIC, so no HTTP/3.
- Interfaces without an Ethernet header (WireGuard, `tun` VPNs) aren't supported.
- TLS libraries built into a program (Chrome, Go, rustls) aren't captured.
- Plaintext is cut at 16 KB per call and packets at 1522 bytes.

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
