// conn_types.h  (shared: BPF, C userspace, C++ userspace)
//
// Events for linking TLS plaintext to connections through the socket cookie.
// Every event goes through ONE ring buffer and starts with struct event_hdr,
// so userspace receives them in the order they happened (open -> data -> close)
// and dispatches on hdr.type:
//
//   fentry/tcp_connect, fexit/inet_csk_accept  -> EVENT_CONN_OPEN  (struct conn_event)
//   tp_btf/inet_sock_set_state (-> CLOSE)      -> EVENT_CONN_CLOSE (struct conn_event)
//   uprobe/uretprobe PR_Write / PR_Read        -> EVENT_TLS_DATA   (struct tls_data_event_t)
//
// Userspace keeps the connection table (cookie -> conn_info) and the fallback
// {tgid, ssl} -> cookie table, both built from these events.
//
// Packets are the exception: TC sends struct tc_data_event_t through its own
// ring buffer, rb, without an event_hdr. Userspace joins them to the TLS
// events through conn_id.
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

/* Largest packet TC copies into a tc_data_event_t. */
#define MAX_PACKET_LEN 1522 /* 14 (Ethernet) + 8 (QinQ VLANs) + 1500 (IP MTU) */

/* tc_data_event_t.direction */
enum packet_dir {
    PACKET_DIR_INGRESS = 0,
    PACKET_DIR_EGRESS  = 1,
};

enum event_type {
    EVENT_CONN_OPEN  = 1,       /* struct conn_event */
    EVENT_CONN_CLOSE = 2,       /* struct conn_event */
    EVENT_TLS_DATA   = 3,       /* struct tls_data_event_t */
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
 * Connection identity: what tc_data_event_t and tls_data_event_t carry so userspace
 * can join them. kind says which of cookie, tuple or quic is the identity.
 * With CONN_KIND_TCP_COOKIE the tuple is filled in as well: an ingress packet
 * whose cookie TC couldn't find has only the tuple (CONN_KIND_TUPLE), and
 * userspace matches it to a record that has both. The rest is zero.
 */
enum conn_kind_t {
    CONN_KIND_UNKNOWN    = 0,
    CONN_KIND_TCP_COOKIE = 1,   // identity = socket cookie
    CONN_KIND_TUPLE      = 2,   // identity = 4-tuple + generation (TCP-fallback, UDP, DTLS)
    CONN_KIND_QUIC       = 3,   // identity = QUIC Connection ID
};

struct four_tuple_t {
    __u8  family;      // AF_INET / AF_INET6
    __u8  l4proto;     // IPPROTO_TCP / IPPROTO_UDP
    __u16 _pad;
    __u8  saddr[16];   // local end; IPv4 in first 4 bytes, or full IPv6
    __u8  daddr[16];   // remote end
    __u16 sport;       // local port, host byte order
    __u16 dport;       // remote port, host byte order
};                              /* 40 bytes */

union sockaddr_t {               // one endpoint (IP + port + family); v4 OR v6
  struct sockaddr     sa;        // generic: read .sa_family to know which below
  struct sockaddr_in  in4;       // IPv4
  struct sockaddr_in6 in6;       // IPv6
};


struct tuple_id_t {                 // CONN_KIND_TUPLE
    struct four_tuple_t tuple;
    __u64 generation;               // creation tsid; 0 if bounded by SYN/FIN
};                                  /* 48 bytes */

struct quic_id_t {                  // CONN_KIND_QUIC
    __u8 cid[20];                   // Connection ID, up to 20 bytes
    __u8 cid_len;
    __u8 _pad[3];
};                                  /* 24 bytes */

struct conn_id_t {
    __u32 kind;                     // enum conn_kind_t — which identity below is valid
    __u32 tgid;                     // owning process (attribution)
    __u64 start_time_ticks;         // optional: pins the process instance; attribution only

    __u64             cookie;       // valid iff kind == CONN_KIND_TCP_COOKIE
    struct tuple_id_t tuple;        // valid if kind == CONN_KIND_TUPLE or CONN_KIND_TCP_COOKIE
    struct quic_id_t  quic;         // valid iff kind == CONN_KIND_QUIC
};                                  /* 96 bytes */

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
    __u64 start_ns;             /* bpf_ktime_get_ns() at connect/accept       */
    struct conn_id_t conn_id;
    union sockaddr_t laddr;        // local  endpoint (IP:port)  ─┐ together =
    union sockaddr_t raddr;        // remote endpoint (IP:port)  ─┘ the 4-tuple
    
    __s64 wr_bytes, rd_bytes;         // running totals, syscall layer (ciphertext)
    __s64 last_reported_bytes;        // byte total at last stats report (throttling)
    __s64 app_wr_bytes, app_rd_bytes; // running totals, app layer (plaintext/uprobe)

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

/*
 * Everything about one TLS read or write call except its data. It's also the
 * value of tls_scratch while the call runs: the uprobe fills part of it at
 * entry, tcp_sendmsg or tcp_recvmsg add conn_id and seq, and the uretprobe
 * completes it and copies it into the tls_data_event_t it sends.
 */
struct tls_attr_t {
    struct event_hdr hdr;       /* first: the events ring dispatches on hdr.type */
    struct conn_id_t conn_id;   /* CONN_KIND_UNKNOWN = not identified;
                                   userspace falls back to {tgid, ssl} */
    __u64 ssl;                  /* SSL* / PRFileDesc* (user address)        */
    __u64 buf;                  /* caller's plaintext buffer (user address):
                                   only the uretprobe uses it, to copy data[] */
    __u32 tgid;
    __u32 tid;
    __u32 data_len;             /* bytes stored in data[]                   */
    __u32 total_len;            /* bytes the call returned; > data_len when truncated */
    __u32 seq;                  /* TCP sequence number of the first byte the call
                                   sent (write) or read (read): this connection's
                                   egress (write) or ingress (read) packets from
                                   seq on carry its ciphertext */
    __u8  op;                   /* enum tls_op  */
    __u8  lib;                  /* enum tls_lib */
    __u8  _pad[2];
    char  comm[16];
};                              /* 168 bytes */

/* EVENT_TLS_DATA: plaintext from one TLS read or write call. */
struct tls_data_event_t {
    struct tls_attr_t attr;
    __u8  data[TLS_MAX_DATA];   /* valid up to attr.data_len */
};                              /* 168 + TLS_MAX_DATA bytes */

/* One packet seen by TC (tc_monitor.bpf.c), sent through rb, not events: it
 * has no event_hdr. */
struct tc_data_event_t {
    __u8 direction; /* ingress/egress */
    __u8 has_seq;   /* 1 when seq is set: a TCP packet, either direction */
    __u8 _pad[2];
    __u32 length;
    /* The connection this packet belongs to: the same value the TLS events
     * carry. TCP packets get kind CONN_KIND_TCP_COOKIE: at egress
     * bpf_get_socket_cookie() of the sending socket; at ingress, where the
     * kernel hasn't matched the packet to its socket yet, the cookie looked
     * up by the packet's tuple in tuple_to_cookie. An ingress TCP packet
     * whose connection isn't there (opened before sonde started, or not
     * accepted yet) gets CONN_KIND_TUPLE. Everything else is
     * CONN_KIND_UNKNOWN: non-TCP packets and outgoing packets with no local
     * socket. */
    struct conn_id_t conn_id;
    /* bpf_ktime_get_ns() when TC saw the packet: the same clock as the TLS
     * events' hdr.timestamp_ns (time since boot, not wall-clock time). */
    __u64 timestamp_ns;
    /* Sequence number from the TCP header, host byte order: egress packets
     * match the TLS writes' seq, ingress packets the reads'. 0 is a valid
     * sequence number, so check has_seq, not seq. */
    __u32 seq;
    __u8 _pad2[4];  /* pos is 8-byte aligned: the compiler would leave a hole here */
    __u64 pos;
    __u8 data[MAX_PACKET_LEN];
    __u8 _pad3[6];  /* rounds the size up to a multiple of 8, as the compiler would */
};                              /* 1656 bytes */

#ifdef __cplusplus
}
#endif
#endif // CONN_TYPES_H
