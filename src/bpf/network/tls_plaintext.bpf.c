#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include "events/events_net.h"
#include "conn_types.h"
#include "conn_maps.h"

#define SSL_RBIO_OFFSET 0x50 // 32 bytes // 0x10
#define BIO_NUM_OFFSET  0x30 // 0x38

#define PRFILEDESC_SECRET_OFFSET 0x08 // offsetof(struct PRFileDesc, secret)
#define PRFILEDESC_LOWER_OFFSET  0x10 // offsetof(struct PRFileDesc, lower)
#define MDFILEDESC_OSFD_OFFSET   0x1c // offsetof(struct _MDFileDesc, osfd)
#define PRFILEPRIVATE_MD_OSFD_OFFSET 0x1c // Offset of md.osfd inside PRFilePrivate


struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1024 * 1024);
} rb SEC(".maps");


char LICENSE[] SEC("license") = "GPL";


static __always_inline int extract_prfdesc_osfd(void *fd) {
    if (!fd) 
        return -1;

    void *current = fd;
    void *lower = NULL;
    int socket_fd = -1;

    #pragma unroll
    for (int i = 0; i < 5; i++) {
        lower = NULL;
        // Read current->lower (pass &lower as dst buffer)
        if (bpf_probe_read_user(&lower, sizeof(lower), current + PRFILEDESC_LOWER_OFFSET) != 0) {
            break;
        }

        // When lower is NULL, 'current' is the bottom OS layer
        if (!lower) {
            void *secret = NULL;
            // Read current->secret
            if (bpf_probe_read_user(&secret, sizeof(secret), current + PRFILEDESC_SECRET_OFFSET) == 0 && secret) {
                // Read secret->md.osfd at offset 0x20
                bpf_probe_read_user(&socket_fd, sizeof(socket_fd), secret + PRFILEPRIVATE_MD_OSFD_OFFSET);
            }
            break;
        }

        // Step down to next layer
        current = lower;
    }

    return socket_fd;
}

// SEC("uprobe/PR_Write")
// int BPF_UPROBE(uprobe_pr_write_entry, void *fd, const void *buf, int amount) {
//     if (amount <= 0 || !buf || !fd) {
//         return 0;
//     }
//     struct network_data *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
//     if (!e) {
//         return 0;
//     }

//     e->socket_fd = extract_prfdesc_osfd(fd);
//     e->source = 1;

//     __u32 copy_len = (__u32)amount;
//     if (copy_len > sizeof(e->data)) {
//         copy_len = sizeof(e->data);
//     }
//     e->data_len = copy_len;

//     bpf_probe_read_user(e->data, copy_len, buf);
    
//     bpf_ringbuf_submit(e, 0);
//     return 0;
// }

SEC("uprobe/PR_Write")
int BPF_UPROBE(uprobe_pr_write_entry, void *fd, const void *buf, int amount) {
    if (amount <= 0 || !buf || !fd) {
        return 0;
    }
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    /*
     * Only note where the data is. The uretprobe copies it into a tls_event,
     * once PR_Write has returned and the cookie is known: by then
     * on_tcp_sendmsg has filled in .cookie, and the return value says how
     * many bytes were really written. buf still holds the plaintext then,
     * because NSS encrypts into its own buffer.
     */
    struct tls_call call = {
        .ssl    = (__u64)fd,
        .buf    = (__u64)buf,
        .cookie = 0,
        .len    = (__u32)amount,
        .op     = TLS_OP_WRITE,
        .lib    = TLS_LIB_NSS,
    };

    bpf_map_update_elem(&tls_scratch, &pid_tgid, &call, BPF_ANY);
    return 0;
}

SEC("uretprobe/PR_Write")
int BPF_URETPROBE(uprobe_pr_write_exit, int ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct tls_call *call = bpf_map_lookup_elem(&tls_scratch, &pid_tgid);
    struct tls_event *e;
    __u32 n;

    if (!call) {
        return 0;
    }

    /*
     * PR_Write is NSPR's generic write: it is also used for files and pipes.
     * Only writes that reached a TCP socket (on_tcp_sendmsg set the cookie)
     * are network traffic. Nothing written (ret <= 0) means nothing to report.
     */
    if (ret <= 0 || !call->cookie) {
        goto out;
    }

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        goto out;   /* ring buffer full: event lost */
    }

    /*
     * Reserved memory is not zeroed, so set every field before data[]
     * explicitly. data[] itself is only valid up to data_len.
     */
    e->hdr.type         = EVENT_TLS_DATA;
    e->hdr._pad         = 0;
    e->hdr.timestamp_ns = bpf_ktime_get_ns();
    e->cookie           = call->cookie;
    e->ssl              = call->ssl;
    e->tgid             = pid_tgid >> 32;
    e->tid              = (__u32)pid_tgid;
    e->total_len        = ret;
    e->op               = call->op;
    e->lib              = call->lib;
    __builtin_memset(e->_pad, 0, sizeof(e->_pad));
    bpf_get_current_comm(e->comm, sizeof(e->comm));

    n = ret;
    if (n > TLS_MAX_DATA) {
        n = TLS_MAX_DATA;
    }
    /* Fails if the page isn't resident (BPF can't take a page fault); report 0 bytes then. */
    if (bpf_probe_read_user(e->data, n, (const void *)call->buf) == 0) {
        e->data_len = n;
    } else {
        e->data_len = 0;
    }

    bpf_ringbuf_submit(e, 0);

out:
    /* Always: the call is over, whatever happened. */
    bpf_map_delete_elem(&tls_scratch, &pid_tgid);
    return 0;
}