#ifndef __EVENT_NET_H_
#define __EVENT_NET_H_

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif


/* Standard Ethernet Layer 3 Protocol Identifiers (EtherType) */
#define ETH_P_LOOP        0x0060  /* Ethernet Loopback packet */
#define ETH_P_ALL         0x0003  /* Wildcard / Promiscuous capture internal token */
#define ETH_P_IP          0x0800  /* Internet Protocol version 4 (IPv4) */
#define ETH_P_ARP         0x0806  /* Address Resolution Protocol (ARP) */
#define ETH_P_RARP        0x8035  /* Reverse ARP */
#define ETH_P_8021Q       0x8100  /* 802.1Q VLAN Tagged frame */
#define ETH_P_8021AD      0x88A8  /* 802.1ad Service VLAN Tagged frame (Q-in-Q) */
#define ETH_P_PPP_DISC    0x8863  /* PPPoE Discovery Messages */
#define ETH_P_PPP_SES     0x8864  /* PPPoE Session Messages */
#define ETH_P_IPV6        0x86DD  /* Internet Protocol version 6 (IPv6) */

#define TC_ACT_OK 0

#define PACKET_DIR_INGRESS 0
#define PACKET_DIR_EGRESS 1

#define MAX_PACKET_LEN 1522 /* 14 (Ethernet) + 8 (QinQ VLANs) + 1500 (IP MTU) */
#define MAX_INET_PAYLOAD_LEN 1024


// struct {
// 	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
// 	__uint(max_entries, 2048);
// 	__uint(key_size, __u32);
// 	__uint(value_size, sizeof(struct inet_packet));
// 	__uint(values, struct inet_packet);
// }

// struct {
//     __uint(type, BPF_MAP_TYPE_RINGBUF);
//     __uint(max_entries, 256 * 1024); /* 256 KB buffer */
// } rb SEC(".maps");


struct packet {
	__u8 direction;
	__u8 has_seq;	/* 1 when seq is set: an egress TCP packet */
	__u8 pad[2];
	__u32 length;
	/* bpf_get_socket_cookie() of the sending socket: the same value the TLS
	 * events carry. Egress only; 0 at ingress, where the kernel has not
	 * looked the socket up yet, and for packets with no local socket. */
	__u64 cookie;
	/* bpf_ktime_get_ns() when TC saw the packet: the same clock as the TLS
	 * events' hdr.timestamp_ns (time since boot, not wall-clock time). */
	__u64 timestamp_ns;
	/* Sequence number from the TCP header, host byte order: matches the TLS
	 * events' seq. Egress only. 0 is a valid sequence number, so check
	 * has_seq, not seq. */
	__u32 seq;
	__u8 data[MAX_PACKET_LEN];
};

struct ether_packet {
};

struct inet_packet {
    __be32 inet_saddr;
	__u16 inet_sport;

	__be32 inet_daddr;
	__u16 inet_dport;
	__u8 payload[MAX_INET_PAYLOAD_LEN];
};

struct network_data {
    char data[MAX_INET_PAYLOAD_LEN];
    int socket_fd;
    int source; // 0 for SSL_write and 1 for PR_write
    int data_len;
};

#endif // __EVENT_NET_H_