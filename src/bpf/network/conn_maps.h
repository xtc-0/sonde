// conn_maps.h  (BPF side only)
//
// Only the state a BPF program needs while it runs lives here. Everything
// else is sent through the events ring buffer and joined in userspace.
//
// Flow for one PR_Write (PR_Read is the same with tcp_recvmsg):
//
//   uprobe PR_Write entry    tls_scratch[pid_tgid] = tls_attr_t { ssl, buf, tgid,
//                                tid, op, lib }, the rest 0 (conn_id UNKNOWN)
//   fentry tcp_sendmsg(sk)   if tls_scratch[pid_tgid] exists, first call only:
//                                .conn_id = { TCP_COOKIE, tgid, cookie, tuple }
//                                .seq     = tcp_sk(sk)->write_seq
//                            (reads: tcp_recvmsg, .seq = tcp_sk(sk)->copied_seq)
//   uretprobe PR_Write       complete the attributes (hdr, total_len, comm),
//                            copy them into a reserved tls_data_event_t, read
//                            ret bytes from .buf into its data -> events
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

/*
 * pid_tgid -> the attributes of the TLS call that thread is inside right now
 * (struct tls_attr_t, 168 bytes; the data never goes through here). Required in the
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
    __type(value, struct tls_attr_t);
} tls_scratch SEC(".maps") __attribute__((weak));

/*
 * local/remote tuple -> cookie. TC ingress (tc_monitor.bpf.c) looks packets
 * up here to tag them with their cookie: skb->sk is not set yet at ingress.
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

/*
 * Never used. The structs store these enums in __u8/__u32 fields, so nothing
 * else puts them into the object's BTF; with these the skeleton generates
 * types::packet_dir, types::event_type, ... and Rust needs no copy of the
 * values. Weak, like the maps: every .bpf.c that includes this file defines
 * them, and the linker keeps one.
 */
enum packet_dir  packet_dir_btf_anchor __weak;
enum event_type  event_type_btf_anchor __weak;
enum tls_op      tls_op_btf_anchor     __weak;
enum conn_kind_t conn_kind_btf_anchor  __weak;

#endif // CONN_MAPS_H
