#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include "events_net.h"
#include "conn_types.h"
#include "conn_maps.h"     /* tuple_to_cookie */
#include "conn_tuple.h"
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    /* 4 MB: about 2,500 records of 1,656 bytes. Must be a power of two. */
    __uint(max_entries, 4 * 1024 * 1024);
} rb SEC(".maps");

/* Never used. It puts struct tc_data_event_t, the record sent through rb, into
 * the object's BTF (a local variable's type does not get there), so the
 * skeleton generates its Rust version: types::tc_data_event_t. */
struct tc_data_event_t *tc_data_event_btf_anchor;

/*
 * Reads the sequence number from the packet's TCP header, in host byte order.
 * Returns false when the packet is not TCP over IPv4 or IPv6. IPv6 extension
 * headers are not followed: a packet with any is skipped.
 */
static __always_inline bool tcp_seq(struct __sk_buff *ctx, __u32 *seq)
{
    void *data_end = (void *)(__u64)ctx->data_end;
    void *data = (void *)(__u64)ctx->data;
    struct ethhdr *eth = data;
    struct tcphdr *tcp;

    if ((void *)(eth + 1) > data_end) {
        return false;
    }

    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > data_end || ip->protocol != IPPROTO_TCP || ip->ihl < 5) {
            return false;
        }
        /* ihl counts 32-bit words: the IPv4 header can carry options. */
        tcp = (void *)ip + ip->ihl * 4;
    } else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = (void *)(eth + 1);
        if ((void *)(ip6 + 1) > data_end || ip6->nexthdr != IPPROTO_TCP) {
            return false;
        }
        tcp = (void *)(ip6 + 1);
    } else {
        return false;
    }

    if ((void *)(tcp + 1) > data_end) {
        return false;
    }
    *seq = bpf_ntohl(tcp->seq);
    return true;
}

/*
 * Builds the connection's tuple from a packet's headers, the same way
 * sock_to_tuple() (conn_tuple.h) builds it from the socket, so the two can be
 * compared and used as the same tuple_to_cookie key. The local end is the
 * source of an outgoing packet and the destination of an incoming one. Like
 * sock_to_tuple(): addresses in network byte order (IPv4 in [0], the rest 0),
 * ports in host byte order, padding zeroed. Dual-stack sockets are stored as
 * IPv4, which is what their packets are on the wire. Returns false when the
 * packet is not TCP over IPv4 or IPv6 (extension headers not followed, as in
 * tcp_seq()): sock_cookie.bpf.c only stores TCP connections.
 */
static __always_inline bool packet_tuple(struct __sk_buff *ctx, __u8 direction,
                                         struct conn_tuple *t)
{
    void *data_end = (void *)(__u64)ctx->data_end;
    void *data = (void *)(__u64)ctx->data;
    struct ethhdr *eth = data;
    struct tcphdr *tcp;
    bool egress = direction == PACKET_DIR_EGRESS;

    __builtin_memset(t, 0, sizeof(*t));

    if ((void *)(eth + 1) > data_end) {
        return false;
    }

    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > data_end || ip->protocol != IPPROTO_TCP || ip->ihl < 5) {
            return false;
        }
        t->family   = CONN_AF_INET;
        t->laddr[0] = egress ? ip->saddr : ip->daddr;
        t->raddr[0] = egress ? ip->daddr : ip->saddr;
        /* ihl counts 32-bit words: the IPv4 header can carry options. */
        tcp = (void *)ip + ip->ihl * 4;
    } else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = (void *)(eth + 1);
        if ((void *)(ip6 + 1) > data_end || ip6->nexthdr != IPPROTO_TCP) {
            return false;
        }
        t->family = CONN_AF_INET6;
        if (egress) {
            __builtin_memcpy(t->laddr, &ip6->saddr, sizeof(t->laddr));
            __builtin_memcpy(t->raddr, &ip6->daddr, sizeof(t->raddr));
        } else {
            __builtin_memcpy(t->laddr, &ip6->daddr, sizeof(t->laddr));
            __builtin_memcpy(t->raddr, &ip6->saddr, sizeof(t->raddr));
        }
        tcp = (void *)(ip6 + 1);
    } else {
        return false;
    }

    if ((void *)(tcp + 1) > data_end) {
        return false;
    }
    t->protocol = IPPROTO_TCP;
    t->lport    = bpf_ntohs(egress ? tcp->source : tcp->dest);
    t->rport    = bpf_ntohs(egress ? tcp->dest : tcp->source);
    return true;
}

static __always_inline int trace_tc(struct __sk_buff *ctx, __u8 direction) {
    void *data_end = (void *)(__u64)ctx->data_end;
    void *data = (void *)(__u64) ctx->data;

    struct ethhdr *l2 = (struct ethhdr *) data;
    if ((void *) (l2 + 1) > data_end) {
        return 0;
    }

    struct iphdr *l3 = (struct iphdr *)(l2 + 1);
    if ((void *)(l3 + 1) > data_end) {
        return 0;
    }

    __u32 copy_len = ctx->len;
    if (copy_len == 0) {
        return TC_ACT_OK;
    }
    if (copy_len > MAX_PACKET_LEN) {
        copy_len = MAX_PACKET_LEN;
    }
    
    struct tc_data_event_t *tc_data_event = bpf_ringbuf_reserve(&rb, sizeof(*tc_data_event), 0);

    if (!tc_data_event) {
        return TC_ACT_OK;
    }
    
    tc_data_event->length = copy_len;
    tc_data_event->direction = direction;
    tc_data_event->timestamp_ns = bpf_ktime_get_ns();
    /* Reserved memory is not zeroed, so set these in both directions. */
    /* All zero: kind CONN_KIND_UNKNOWN. */
    __builtin_memset(&tc_data_event->conn_id, 0, sizeof(tc_data_event->conn_id));
    tc_data_event->seq = 0;
    tc_data_event->has_seq = 0;
    __builtin_memset(tc_data_event->_pad, 0, sizeof(tc_data_event->_pad));
    __builtin_memset(tc_data_event->_pad2, 0, sizeof(tc_data_event->_pad2));
    __builtin_memset(tc_data_event->_pad3, 0, sizeof(tc_data_event->_pad3));
    struct conn_tuple tuple;
    if (direction == PACKET_DIR_EGRESS) {
        tc_data_event->has_seq = tcp_seq(ctx, &tc_data_event->seq);
        /* A cookie identifies TCP connections only: other protocols get
         * CONN_KIND_TUPLE or CONN_KIND_QUIC, which nothing fills in yet. The
         * owning process (conn_id.tgid) isn't known here: TC doesn't run in
         * the sender's context. */
        __u64 cookie = bpf_get_socket_cookie(ctx);
        if (tc_data_event->has_seq && cookie) {
            tc_data_event->conn_id.kind = CONN_KIND_TCP_COOKIE;
            tc_data_event->conn_id.cookie = cookie;
            if (packet_tuple(ctx, direction, &tuple)) {
                conn_id_set_tuple(&tc_data_event->conn_id, &tuple);
            }
        }
    } else {
        /* The incoming seq counts the other side's bytes: it matches the
         * reads' seq (copied_seq at tcp_recvmsg), not the writes'. */
        tc_data_event->has_seq = tcp_seq(ctx, &tc_data_event->seq);
        /*
         * The kernel hasn't matched an incoming packet to its socket yet at
         * TC ingress, so bpf_get_socket_cookie(ctx) would give 0. Look the
         * cookie up by the packet's tuple instead: sock_cookie.bpf.c stored
         * tuple -> cookie when the connection was made (tcp_connect or
         * inet_csk_accept). No entry (a connection opened before sonde
         * started, or not accepted yet): fall back to the tuple as the id.
         * The TLS events carry the tuple next to their cookie, so userspace
         * can still match the packet to them.
         */
        if (packet_tuple(ctx, direction, &tuple)) {
            conn_id_set_tuple(&tc_data_event->conn_id, &tuple);
            tc_data_event->conn_id.kind = CONN_KIND_TUPLE;
            __u64 *cookie = bpf_map_lookup_elem(&tuple_to_cookie, &tuple);
            if (cookie) {
                tc_data_event->conn_id.kind = CONN_KIND_TCP_COOKIE;
                tc_data_event->conn_id.cookie = *cookie;
            }
        }
    }
    if (bpf_skb_load_bytes(ctx, 0, tc_data_event->data, copy_len) < 0) {
        bpf_ringbuf_discard(tc_data_event, 0);
        return TC_ACT_OK;
    }

    bpf_ringbuf_submit(tc_data_event, 0);

    return TC_ACT_OK;
} 

SEC("tc")
int trace_ingress(struct __sk_buff *ctx) {
   return trace_tc(ctx, PACKET_DIR_INGRESS);
}

SEC("tc")
int trace_egress(struct __sk_buff *ctx) {
    return trace_tc(ctx, PACKET_DIR_EGRESS);
}