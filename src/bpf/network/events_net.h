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



/*
struct socket_data_event_t {
  struct attr_t {
    uint64_t timestamp_ns;
    struct conn_id_t conn_id;          // <-- the join: ties this data to a connection
    enum traffic_protocol_t protocol;
    enum endpoint_role_t role;
    enum traffic_direction_t direction; // ingress / egress
    bool ssl;                           // true = plaintext from uprobe; false = syscall bytes
    enum ssl_source_t ssl_source;
    enum source_function_t source_fn;   // which syscall/func produced it (SSL_write, write, ...)
    uint64_t pos;                       // byte offset within the connection stream (per direction)
    uint32_t msg_size, msg_buf_size;
    bool prepend_length_header; uint32_t length_header;
  } attr;
  char msg[MAX_MSG_SIZE];               // the actual bytes
};
 */