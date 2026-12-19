// conn_types.h  (shared: BPF, C userspace, C++ userspace)
//
// Events for linking TLS plaintext to connections through the socket cookie.
// Every event goes through ONE ring buffer and starts with struct event_hdr,
// so userspace receives them in the order they happened (open -> data -> close)
// and dispatches on hdr.type:
//
//   fentry/tcp_connect, fexit/inet_csk_accept  -> EVENT_CONN_OPEN  (struct conn_event)
//   tp_btf/inet_sock_set_state (-> CLOSE)      -> EVENT_CONN_CLOSE (struct conn_event)
//   uprobe/uretprobe SSL_write / SSL_read      -> EVENT_TLS_DATA   (struct tls_event)
//
// Userspace keeps the connection table (cookie -> conn_info) and the fallback
// {tgid, ssl} -> cookie table, both built from these events.
//
// Every struct has explicit padding so the layout is identical in BPF and
// userspace, and so map keys contain no uninitialised holes (a hash lookup
// compares every byte of the key, padding included).
#ifndef CONN_TYPES_H
#define CONN_TYPES_H

#ifdef __cplusplus
extern "C" {
#endif

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

/* AF_* are macros, so vmlinux.h does not have them. IPPROTO_TCP/UDP are enums
 * and come from vmlinux.h (BPF) or <netinet/in.h> (userspace). */
#define CONN_AF_INET  2
#define CONN_AF_INET6 10

/* Largest plaintext chunk copied per TLS call (one full TLS record). */
#define TLS_MAX_DATA 16384

enum event_type {
    EVENT_CONN_OPEN  = 1,       /* struct conn_event */
    EVENT_CONN_CLOSE = 2,       /* struct conn_event */
    EVENT_TLS_DATA   = 3,       /* struct tls_event  */
    EVENT_PACKET     = 4,       /* reserved for TC packet events */
};

enum conn_origin {
    CONN_ORIGIN_CONNECT = 1,    /* we called connect() (outbound) */
    CONN_ORIGIN_ACCEPT  = 2,    /* we accepted it (inbound)       */
};

enum tls_op {
    TLS_OP_WRITE = 1,           /* SSL_write / PR_Write: plaintext we sent     */
    TLS_OP_READ  = 2,           /* SSL_read  / PR_Read:  plaintext we received */
};

enum tls_lib {
    TLS_LIB_OPENSSL = 1,
    TLS_LIB_NSS     = 2,
    TLS_LIB_GNUTLS  = 3,
};

/* First member of every event. */
struct event_hdr {
    __u32 type;                 /* enum event_type   */
    __u32 _pad;
    __u64 timestamp_ns;         /* bpf_ktime_get_ns() */
};                              /* 16 bytes */

/*
 * A connection as seen from this host: local and remote, not source and
 * destination. TC builds the same key for both directions:
 *   egress:  local = packet source,      remote = packet destination
 *   ingress: local = packet destination, remote = packet source
 */
struct conn_tuple {
    __u32 laddr[4];             /* network byte order; IPv4 uses [0], rest 0 */
    __u32 raddr[4];
    __u16 lport;                /* host byte order */
    __u16 rport;
    __u8  family;               /* CONN_AF_INET / CONN_AF_INET6 */
    __u8  protocol;             /* IPPROTO_TCP / IPPROTO_UDP     */
    __u8  _pad[2];
};                              /* 40 bytes */

/* One connection. Also the value type for the userspace connection table. */
struct conn_info {
    __u64 cookie;               /* bpf_get_socket_cookie(sk): unique per boot */
    __u64 start_ns;             /* bpf_ktime_get_ns() at connect/accept       */
    struct conn_tuple tuple;
    __u32 tgid;                 /* process that owns the socket               */
    __u8  origin;               /* enum conn_origin                           */
    __u8  _pad[3];
    char  comm[16];             /* process name                               */
};                              /* 80 bytes */

/* EVENT_CONN_OPEN / EVENT_CONN_CLOSE */
struct conn_event {
    struct event_hdr hdr;
    struct conn_info info;
};                              /* 96 bytes */

/* EVENT_TLS_DATA: plaintext from one TLS read or write call. */
struct tls_event {
    struct event_hdr hdr;
    __u64 cookie;               /* 0 = not identified; userspace falls back to {tgid, ssl} */
    __u64 ssl;                  /* SSL* / PRFileDesc* (user address)        */
    __u32 tgid;
    __u32 tid;
    __u32 data_len;             /* bytes stored in data[]                   */
    __u32 total_len;            /* bytes the call returned; > data_len when truncated */
    __u32 seq;                  /* TCP sequence number of the first byte the call
                                   sent: this cookie's packets from seq on carry
                                   its ciphertext */
    __u8  op;                   /* enum tls_op  */
    __u8  lib;                  /* enum tls_lib */
    __u8  _pad[2];
    char  comm[16];
    __u8  data[TLS_MAX_DATA];
};                              /* 72 + TLS_MAX_DATA bytes */

#ifdef __cplusplus
}
#endif
#endif // CONN_TYPES_H
