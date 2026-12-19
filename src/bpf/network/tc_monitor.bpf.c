#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include "events_net.h"
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    /* 4 MB: about 2,700 packets of 1,552 bytes. Must be a power of two. */
    __uint(max_entries, 4 * 1024 * 1024);
} rb SEC(".maps");

/* Never used. It puts struct packet, the record sent through rb, into the
 * object's BTF (a local variable's type does not get there), so the skeleton
 * generates its Rust version: types::packet. */
struct packet *packet_btf_anchor;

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
    
    struct packet *packet = bpf_ringbuf_reserve(&rb, sizeof(*packet), 0);

    if (!packet) {
        return TC_ACT_OK;
    }
    
    packet->length = copy_len;
    packet->direction = direction;
    packet->timestamp_ns = bpf_ktime_get_ns();
    /* Reserved memory is not zeroed, so set these in both directions. */
    packet->cookie = 0;
    packet->seq = 0;
    packet->has_seq = 0;
    if (direction == PACKET_DIR_EGRESS) {
        packet->cookie = bpf_get_socket_cookie(ctx);
        packet->has_seq = tcp_seq(ctx, &packet->seq);
    }
    if (bpf_skb_load_bytes(ctx, 0, packet->data, copy_len) < 0) {
        bpf_ringbuf_discard(packet, 0);
        return TC_ACT_OK;
    }

    bpf_ringbuf_submit(packet, 0);

    return TC_ACT_OK;
} 

SEC("tc")
int trace_ingress(struct __sk_buff *ctx) {
   return trace_tc(ctx, 0);
}

SEC("tc")
int trace_egress(struct __sk_buff *ctx) {
    return trace_tc(ctx, 1);
}