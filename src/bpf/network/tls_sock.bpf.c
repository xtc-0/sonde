#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "conn_maps.h"
#include "conn_types.h"
#include "conn_tuple.h"

SEC("fentry/tcp_sendmsg")
int BPF_PROG(on_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    /*
     * Ignore unless this thread is inside a PR_Write. A PR_Read can send too
     * (a handshake message, an alert), but a read's seq must come from
     * tcp_recvmsg: the sending side counts the other direction's bytes.
     */
    struct tls_attr_t *attr = bpf_map_lookup_elem(&tls_scratch, &pid_tgid);
    if (!attr || attr->op != TLS_OP_WRITE) {
        return 0;
    }

    /*
     * The map value is updated in place through the pointer, no
     * bpf_map_update_elem needed. Only this thread uses this key, so there is
     * no race. A large PR_Write can call tcp_sendmsg several times, always on
     * the same socket: only the first call records anything, so .seq is where
     * the call's first byte goes, not where its last chunk starts.
     */
    if (attr->conn_id.kind != CONN_KIND_UNKNOWN) {
        return 0;
    }

    /*
     * write_seq is the sequence number the next byte queued on this socket
     * gets. A C cast to struct tcp_sock is not enough for the verifier: the
     * helper checks that sk really is one.
     */
    struct tcp_sock *tp = bpf_skc_to_tcp_sock(sk);
    if (tp) {
        attr->seq = tp->write_seq;
    }
    attr->conn_id.kind   = CONN_KIND_TCP_COOKIE;
    attr->conn_id.tgid   = pid_tgid >> 32;
    attr->conn_id.cookie = bpf_get_socket_cookie(sk);
    /* The tuple too: it matches packets that TC could only tag with a tuple. */
    struct conn_tuple tuple;
    if (sock_to_tuple(sk, &tuple)) {
        conn_id_set_tuple(&attr->conn_id, &tuple);
    }
    return 0;
}

SEC("fentry/tcp_recvmsg")
int BPF_PROG(on_tcp_recvmsg, struct sock *sk, struct msghdr *msg, size_t len,
             int flags, int *addr_len)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    /* Ignore unless this thread is inside a PR_Read. */
    struct tls_attr_t *attr = bpf_map_lookup_elem(&tls_scratch, &pid_tgid);
    if (!attr || attr->op != TLS_OP_READ) {
        return 0;
    }

    /*
     * First call only, as in on_tcp_sendmsg: NSS can read one record in
     * pieces (its 5-byte header, then the rest), and .seq must be where the
     * call's first byte came from.
     */
    if (attr->conn_id.kind != CONN_KIND_UNKNOWN) {
        return 0;
    }

    /*
     * copied_seq is the sequence number of the next byte the application
     * reads from this socket: the first byte this call gets. It has to be
     * read here, at entry: by fexit it has moved past what was read.
     */
    struct tcp_sock *tp = bpf_skc_to_tcp_sock(sk);
    if (tp) {
        attr->seq = tp->copied_seq;
    }
    attr->conn_id.kind   = CONN_KIND_TCP_COOKIE;
    attr->conn_id.tgid   = pid_tgid >> 32;
    attr->conn_id.cookie = bpf_get_socket_cookie(sk);
    /* The tuple too: it matches packets that TC could only tag with a tuple. */
    struct conn_tuple tuple;
    if (sock_to_tuple(sk, &tuple)) {
        conn_id_set_tuple(&attr->conn_id, &tuple);
    }
    return 0;
}
