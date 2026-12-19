// conn_maps.h  (BPF side only)
//
// Only the state a BPF program needs while it runs lives here. Everything
// else is sent through the events ring buffer and joined in userspace.
//
// Flow for one SSL_write (SSL_read is the same with tcp_recvmsg):
//
//   uprobe SSL_write entry   tls_scratch[pid_tgid] = { ssl, buf, len, cookie = 0 }
//   fentry tcp_sendmsg(sk)   if tls_scratch[pid_tgid] exists, first call only:
//                                .cookie = bpf_get_socket_cookie(sk)
//                                .seq    = tcp_sk(sk)->write_seq
//   uretprobe SSL_write      read ret bytes from .buf -> EVENT_TLS_DATA on events
//                            delete tls_scratch[pid_tgid]
//
// Read the buffer at return for writes too: the caller's buffer still holds
// the plaintext (the library encrypts into its own buffer), and ret tells you
// how many bytes were actually sent.
#ifndef CONN_MAPS_H
#define CONN_MAPS_H

#include <bpf/bpf_helpers.h>
#include "conn_types.h"

#define MAX_CONNS        65536
#define MAX_TLS_INFLIGHT 10240  /* threads inside a TLS call at the same time */

/* Lives only for the duration of one SSL_read/SSL_write call. */
struct tls_call {
    __u64 ssl;                  /* SSL* / PRFileDesc* (user address) */
    __u64 buf;                  /* caller's plaintext buffer         */
    __u64 cookie;               /* set by tcp_sendmsg/tcp_recvmsg; 0 = not seen */
    __u32 len;                  /* length the caller asked for       */
    __u32 seq;                  /* TCP sequence number of the first byte the
                                   call sends; set together with .cookie */
    __u8  op;                   /* enum tls_op                       */
    __u8  lib;                  /* enum tls_lib                      */
    __u8  _pad[6];
};

/*
 * pid_tgid -> the TLS call that thread is inside right now. Required in the
 * kernel: tcp_sendmsg/tcp_recvmsg must know immediately whether the current
 * thread is inside a TLS call.
 *
 * LRU: the uretprobe deletes each entry, but never runs if the thread dies
 * inside the call. Those entries would stay forever and could fill the map;
 * LRU evicts the oldest when it is full.
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_TLS_INFLIGHT);
    __type(key, __u64);
    __type(value, struct tls_call);
} tls_scratch SEC(".maps") __attribute__((weak));

/*
 * local/remote tuple -> cookie. Optional: only needed if the TC programs
 * filter or tag packets in the kernel (skb->sk is not set yet at ingress).
 * Add at connect/accept, delete at close (read the tuple from sk there).
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_CONNS);
    __type(key, struct conn_tuple);
    __type(value, __u64);
} tuple_to_cookie SEC(".maps") __attribute__((weak));

/* All events (each starts with struct event_hdr) -> userspace, in order. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} events SEC(".maps") __attribute__((weak));

#endif // CONN_MAPS_H
