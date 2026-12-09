// packet_types.h  (shared: BPF, C userspace, C++ userspace)
#ifndef PACKET_TYPES_H
#define PACKET_TYPES_H

#ifdef __cplusplus
extern "C" {
#endif

#ifndef __VMLINUX_H__
#include <linux/types.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#endif

#define MAX_PAYLOAD_SIZE 16384

struct packet_unenc_data {
    __u32 tgid;
    __u32 socket_fd;
    __u8  plain_data[MAX_PAYLOAD_SIZE];
};

struct packet_header_data {
    __u32 tgid;
    __u32 socket_fd;
    __u16 network_prot;
    __u8  transport_prot;
    union {
        struct iphdr   v4;
        struct ipv6hdr v6;
    } l3;
    union {
        struct tcphdr tcp;
        struct udphdr udp;
    } l4;
};

#ifdef __cplusplus
}
#endif
#endif