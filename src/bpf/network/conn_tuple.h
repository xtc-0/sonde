#ifndef CONN_TUPLE_H
#define CONN_TUPLE_H

// BPF only: include after vmlinux.h, bpf_helpers.h and bpf_endian.h.
#include "conn_types.h"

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
 * Copy a connection's tuple into its conn_id. Always local -> saddr/sport and
 * remote -> daddr/dport, whichever way the packet went, so every record of a
 * connection carries the same bytes. id must be zeroed beforehand: generation
 * is left alone.
 */
static __always_inline void conn_id_set_tuple(struct conn_id_t *id, const struct conn_tuple *t)
{
	struct four_tuple_t *ft = &id->tuple.tuple;

	ft->family  = t->family;
	ft->l4proto = t->protocol;
	__builtin_memcpy(ft->saddr, t->laddr, sizeof(ft->saddr));
	__builtin_memcpy(ft->daddr, t->raddr, sizeof(ft->daddr));
	ft->sport   = t->lport;
	ft->dport   = t->rport;
}

#endif // CONN_TUPLE_H
