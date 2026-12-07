#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "conn_maps.h"

/*
struct inet_sock {
	struct sock sk;
	struct ipv6_pinfo *pinet6;
	long unsigned int inet_flags;
	__be32 inet_saddr;
	__s16 uc_ttl;
	__be16 inet_sport;
	struct ip_options_rcu *inet_opt;
	atomic_t inet_id;
	__u8 tos;
	__u8 min_ttl;
	__u8 mc_ttl;
	__u8 pmtudisc;
	__u8 rcv_tos;
	__u8 convert_csum;
	int uc_index;
	int mc_index;
	__be32 mc_addr;
	u32 local_port_range;
	struct ip_mc_socklist *mc_list;
	struct inet_cork_full cork;
};

*/



char LICENSE[] SEC("license") = "GPL";

/* ::ffff:a.b.c.d — an IPv6 socket talking to an IPv4 peer (dual-stack). */
static __always_inline bool is_v4_mapped(const struct in6_addr *a)
{
	return a->in6_u.u6_addr32[0] == 0 &&
	       a->in6_u.u6_addr32[1] == 0 &&
	       a->in6_u.u6_addr32[2] == bpf_htonl(0x0000ffff);
}

/*
 * Build the local/remote tuple for sk. Returns false for non-IP sockets.
 * Dual-stack sockets are stored as IPv4, because that is what TC sees on
 * the wire.
 */
static __always_inline bool sock_to_tuple(const struct sock *sk, struct conn_tuple *t)
{
	const struct sock_common *skc = &sk->__sk_common;
	__u16 protocol = sk->sk_protocol;

	__builtin_memset(t, 0, sizeof(*t));

	/* MPTCP (262) doesn't fit in a __u8, and its packets are TCP on the wire. */
	t->protocol = protocol == IPPROTO_MPTCP ? IPPROTO_TCP : (__u8)protocol;
	t->lport    = skc->skc_num;                /* already host byte order */
	t->rport    = bpf_ntohs(skc->skc_dport);

	switch (skc->skc_family) {
	case CONN_AF_INET:
		t->family   = CONN_AF_INET;
		t->laddr[0] = skc->skc_rcv_saddr;
		t->raddr[0] = skc->skc_daddr;
		return true;

	case CONN_AF_INET6: {
		struct in6_addr l = skc->skc_v6_rcv_saddr;
		struct in6_addr r = skc->skc_v6_daddr;

		if (is_v4_mapped(&r)) {
			t->family   = CONN_AF_INET;
			t->laddr[0] = l.in6_u.u6_addr32[3];
			t->raddr[0] = r.in6_u.u6_addr32[3];
		} else {
			t->family = CONN_AF_INET6;
			__builtin_memcpy(t->laddr, &l, sizeof(t->laddr));
			__builtin_memcpy(t->raddr, &r, sizeof(t->raddr));
		}
		return true;
	}
	default:
		return false;
	}
}

/*
 * fentry instead of kprobe: sk is a BTF-typed pointer here, which
 * bpf_get_socket_cookie(struct sock *) requires and which allows direct field
 * reads without BPF_CORE_READ.
 *
 * tcp_connect() runs after the local address and port have been chosen and
 * just before the SYN is sent, so the tuple is complete here.
 */
SEC("fentry/tcp_connect")
int BPF_PROG(trace_connect, struct sock *sk)
{
	struct conn_tuple key;
	__u64 cookie;

	if (!sock_to_tuple(sk, &key))
		return 0;

	cookie = bpf_get_socket_cookie(sk);
	bpf_map_update_elem(&tuple_to_cookie, &key, &cookie, BPF_ANY);
	return 0;
}



SEC("fexit/sk_alloc")
int BPF_PROG(trace_sk_alloc_exit, struct net *net, int family, gfp_t priority,
             struct proto *prot, int kern, struct sock *sk)
{
    /* The final parameter (sk) receives the return value */
    if (!sk)
        return 0;

    __u64 cookie = bpf_get_socket_cookie(sk);
    return 0;
}

/* 
 * syncying the socket cookie with connection tuple for the incoming tcp connections
 */
SEC("fexit/inet_csk_accept")
int BPF_PROG(trace_accept, struct sock *sk, struct proto_accept_arg *arg, struct sock *ret) {

	struct conn_tuple key;
	__u64 cookie;

	if (!ret || !sock_to_tuple(ret, &key)) {
		return 0;
	}

	/* The new connection's cookie; sk is the listening socket. */
	cookie = bpf_get_socket_cookie(ret);
	bpf_map_update_elem(&tuple_to_cookie, &key, &cookie, BPF_ANY);
	return 0;
}

/*
 * Fires on every TCP state change. Act only when newstate == TCP_CLOSE:
 * delete the tuple_to_cookie entry and send EVENT_CONN_CLOSE to userspace.
 */
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(trace_close, const struct sock *sk, const int oldstate, const int newstate)
{	
	/*
	 * (sock_to_tuple maps MPTCP to TCP), so it would delete the subflow's entry.
	 */
	if (newstate != TCP_CLOSE || sk->sk_protocol != IPPROTO_TCP) {
		return 0;
	}
	struct conn_tuple key;
	__u64 cookie;
	__u64 *stored;

	if (!sk || !sock_to_tuple(sk, &key)) {
		return 0;
	}

	cookie = bpf_get_socket_cookie((void *)sk);

	/* Only delete our own entry: a newer connection may already reuse this tuple. */
	stored = bpf_map_lookup_elem(&tuple_to_cookie, &key);
	if (!stored || *stored != cookie) {
		return 0;
	}

	bpf_map_delete_elem(&tuple_to_cookie, &key);

	return 0;
}



