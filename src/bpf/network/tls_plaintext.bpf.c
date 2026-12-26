#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include "events_net.h"
#include "conn_types.h"
#include "conn_maps.h"

#define SSL_RBIO_OFFSET 0x50 // 32 bytes // 0x10
#define BIO_NUM_OFFSET  0x30 // 0x38

#define PRFILEDESC_SECRET_OFFSET 0x08 // offsetof(struct PRFileDesc, secret)
#define PRFILEDESC_LOWER_OFFSET  0x10 // offsetof(struct PRFileDesc, lower)
#define MDFILEDESC_OSFD_OFFSET   0x1c // offsetof(struct _MDFileDesc, osfd)
#define PRFILEPRIVATE_MD_OSFD_OFFSET 0x1c // Offset of md.osfd inside PRFilePrivate


char LICENSE[] SEC("license") = "GPL";

/* Never used. It puts struct tls_data_event_t, the record sent through events,
 * into the object's BTF (a local variable's type does not get there), so the
 * skeleton generates its Rust version: types::tls_data_event_t. */
struct tls_data_event_t *tls_data_event_btf_anchor;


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

/*
 * Entry of a TLS read or write call: only note where the data is. fd is the
 * library's connection object: PRFileDesc*, SSL* or gnutls_session_t.
 * The uretprobe copies it into a tls_data_event_t once the call has returned:
 * by then on_tcp_sendmsg (writes) or on_tcp_recvmsg (reads) has filled in
 * .conn_id and .seq, and the return value says how many bytes were really
 * written or read.
 */
static __always_inline int tls_call_enter(void *fd, const void *buf, int amount,
                                          __u8 op, __u8 lib)
{
    if (amount <= 0 || !buf || !fd) {
        return 0;
    }
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    /* Fields not named here start at 0: conn_id.kind is CONN_KIND_UNKNOWN. */
    struct tls_attr_t attr = {
        .ssl  = (__u64)fd,
        .buf  = (__u64)buf,
        .tgid = pid_tgid >> 32,
        .tid  = (__u32)pid_tgid,
        .op   = op,
        .lib  = lib,
    };

    bpf_map_update_elem(&tls_scratch, &pid_tgid, &attr, BPF_ANY);
    return 0;
}

/*
 * Return of a TLS call: sends its plaintext as a tls_data_event_t, then ends
 * the call. buf holds the plaintext in both directions: for a write, it's
 * still the caller's (the library encrypts into its own buffer); for a read,
 * the call has just filled it with ret bytes.
 */
static __always_inline int tls_call_exit(int ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct tls_attr_t *attr = bpf_map_lookup_elem(&tls_scratch, &pid_tgid);
    struct tls_data_event_t *tls_data_event;
    __u32 n;

    if (!attr) {
        return 0;
    }

    /*
     * PR_Write and PR_Read are NSPR's generic I/O: also used for files and
     * pipes. Only calls that reached a TCP socket (tcp_sendmsg or tcp_recvmsg
     * set conn_id) are network traffic. OpenSSL and GnuTLS calls can miss the
     * socket too, when the program sends the ciphertext itself afterwards.
     * ret <= 0 means no data: for a read 0 is end of stream, and a negative
     * value an error such as "would block".
     */
    if (ret <= 0 || attr->conn_id.kind == CONN_KIND_UNKNOWN) {
        goto out;
    }

    /* Complete the attributes with what's only known at return. */
    attr->hdr.type         = EVENT_TLS_DATA;
    attr->hdr.timestamp_ns = bpf_ktime_get_ns();
    attr->total_len        = ret;
    bpf_get_current_comm(attr->comm, sizeof(attr->comm));

    tls_data_event = bpf_ringbuf_reserve(&events, sizeof(*tls_data_event), 0);
    if (!tls_data_event) {
        goto out;   /* ring buffer full: event lost */
    }

    /*
     * Reserved memory is not zeroed. Copying the attributes sets every byte
     * before data[]: the uprobe zeroed the fields it didn't name. data[] is
     * only valid up to data_len.
     */
    tls_data_event->attr = *attr;

    n = ret;
    if (n > TLS_MAX_DATA) {
        n = TLS_MAX_DATA;
    }
    /* Fails if the page isn't resident (BPF can't take a page fault); report 0 bytes then. */
    if (bpf_probe_read_user(tls_data_event->data, n, (const void *)attr->buf) == 0) {
        tls_data_event->attr.data_len = n;
    } else {
        tls_data_event->attr.data_len = 0;
    }

    bpf_ringbuf_submit(tls_data_event, 0);

out:
    /* Always: the call is over, whatever happened. */
    bpf_map_delete_elem(&tls_scratch, &pid_tgid);
    return 0;
}

SEC("uprobe/PR_Write")
int BPF_UPROBE(uprobe_prwrite_traffic, void *fd, const void *buf, int amount)
{
    return tls_call_enter(fd, buf, amount, TLS_OP_WRITE, TLS_LIB_NSS);
}

SEC("uretprobe/PR_Write")
int BPF_URETPROBE(uretprobe_prwrite_traffic, int ret)
{
    return tls_call_exit(ret);
}

/*
 * fd: A pointer to a PRFileDesc object for the file or socket.
 * buf: A pointer to a buffer to hold the data read in. On output, the buffer contains the data.
 * amount: The size of buf (in bytes).
 *
 * Returns
 *   A positive number indicates the number of bytes actually read in.
 *   The value 0 means end of file is reached or the network connection is closed.
 *   The value -1 indicates a failure. To get the reason for the failure, call PR_GetError.
 */
SEC("uprobe/PR_Read")
int BPF_UPROBE(uprobe_prread_traffic, void *fd, void *buf, int amount)
{
    return tls_call_enter(fd, buf, amount, TLS_OP_READ, TLS_LIB_NSS);
}

SEC("uretprobe/PR_Read")
int BPF_URETPROBE(uretprobe_prread_traffic, int ret)
{
    return tls_call_exit(ret);
}

/* OpenSSL (libssl.so). SSL_write_ex and SSL_read_ex are not covered: they return
 * 1 or 0, not a byte count. */
SEC("uprobe/SSL_write")
int BPF_UPROBE(uprobe_ssl_write, void *ssl, const void *buf, int num)
{
    return tls_call_enter(ssl, buf, num, TLS_OP_WRITE, TLS_LIB_OPENSSL);
}

SEC("uretprobe/SSL_write")
int BPF_URETPROBE(uretprobe_ssl_write, int ret)
{
    return tls_call_exit(ret);
}

SEC("uprobe/SSL_read")
int BPF_UPROBE(uprobe_ssl_read, void *ssl, void *buf, int num)
{
    return tls_call_enter(ssl, buf, num, TLS_OP_READ, TLS_LIB_OPENSSL);
}

SEC("uretprobe/SSL_read")
int BPF_URETPROBE(uretprobe_ssl_read, int ret)
{
    return tls_call_exit(ret);
}

/* GnuTLS (libgnutls.so). Sizes are size_t and the return value ssize_t: real
 * sizes fit in an int, and a negative error stays negative. Corked sends and
 * retries with a NULL buffer are missed. */
SEC("uprobe/gnutls_record_send")
int BPF_UPROBE(uprobe_gnutls_send, void *session, const void *data, size_t size)
{
    return tls_call_enter(session, data, size, TLS_OP_WRITE, TLS_LIB_GNUTLS);
}

SEC("uretprobe/gnutls_record_send")
int BPF_URETPROBE(uretprobe_gnutls_send, int ret)
{
    return tls_call_exit(ret);
}

SEC("uprobe/gnutls_record_recv")
int BPF_UPROBE(uprobe_gnutls_recv, void *session, void *data, size_t size)
{
    return tls_call_enter(session, data, size, TLS_OP_READ, TLS_LIB_GNUTLS);
}

SEC("uretprobe/gnutls_record_recv")
int BPF_URETPROBE(uretprobe_gnutls_recv, int ret)
{
    return tls_call_exit(ret);
}
