#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "conn_maps.h"
#include "conn_types.h"

SEC("fentry/tcp_sendmsg")
int BPF_PROG(on_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    /* ignore if not inside an SSL_write/SSL_read on this thread */
    struct tls_call *t_c = bpf_map_lookup_elem(&tls_scratch, &pid_tgid);
    if (!t_c) {
        return 0;
    }

    /*
     * The map value is updated in place through the pointer, no
     * bpf_map_update_elem needed. Only this thread uses this key, so there is
     * no race. A large SSL_write can call tcp_sendmsg several times, always on
     * the same socket, so overwriting is harmless.
     */
    t_c->cookie = bpf_get_socket_cookie(sk);
    return 0;
}

