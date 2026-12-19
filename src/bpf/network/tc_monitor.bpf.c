#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include "events_net.h"
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024); /* 256 KB buffer */
} rb SEC(".maps");

/* Never used. It puts struct packet, the record sent through rb, into the
 * object's BTF (a local variable's type does not get there), so the skeleton
 * generates its Rust version: types::packet. */
struct packet *packet_btf_anchor;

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
    /* Reserved memory is not zeroed, so set the cookie in both directions. */
    packet->cookie = direction == PACKET_DIR_EGRESS ? bpf_get_socket_cookie(ctx) : 0;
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