#ifndef LIBBPF_TC_H__
#define LIBBPF_TC_H__

/*
 * Attach skeleton SEC("tc") programs to an interface through a clsact qdisc.
 *
 *     ATTACH_TC_EGRESS(skel, trace_egress, "eth0");   // returns from caller on error
 *     ...
 *     DETACH_TC_EGRESS(skel, trace_egress, "eth0");
 *
 * Each program is installed as a filter with priority TC_FILTER_PRIORITY and a
 * handle derived from its name, so:
 *   - detaching removes only that program's filter, never other filters on the hook;
 *   - a filter left behind by a crashed run is replaced on restart, not duplicated.
 *
 * TC filters are not tied to the process lifetime: whatever is not detached
 * stays on the interface after the program exits. The clsact qdisc itself is
 * left in place (an empty clsact is harmless).
 *
 * tc_attach()/tc_detach() can be called directly when the caller needs its own
 * error handling instead of the macro's early return.
 */

#include <bpf/libbpf.h>
#include <net/if.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#ifndef TC_FILTER_PRIORITY
#define TC_FILTER_PRIORITY 1
#endif

static inline const char *tc_direction_str(enum bpf_tc_attach_point dir)
{
    switch (dir) {
    case BPF_TC_INGRESS: return "ingress";
    case BPF_TC_EGRESS:  return "egress";
    default:             return "unknown direction";
    }
}

/* Stable, non-zero filter handle for a program name (32-bit FNV-1a). */
static inline __u32 tc_filter_handle(const char *prog_name)
{
    __u32 h = 2166136261u;

    while (*prog_name) {
        h ^= (unsigned char)*prog_name++;
        h *= 16777619u;
    }
    return h ? h : 1;
}

/* Interface index on success, negative errno on failure. */
static inline int tc_ifindex(const char *ifname)
{
    unsigned int ifindex = if_nametoindex(ifname);

    if (!ifindex)
        return errno ? -errno : -ENODEV;
    return (int)ifindex;
}

/* Attach prog to ifname in direction dir. Returns 0 or a negative errno. */
static inline int tc_attach(const struct bpf_program *prog, const char *ifname,
                            enum bpf_tc_attach_point dir)
{
    const char *name = bpf_program__name(prog);
    int ifindex, err;

    ifindex = tc_ifindex(ifname);
    if (ifindex < 0) {
        fprintf(stderr, "tc: interface '%s' not found: %s\n", ifname, strerror(-ifindex));
        return ifindex;
    }

    LIBBPF_OPTS(bpf_tc_hook, hook,
        .ifindex      = ifindex,
        .attach_point = dir,
    );
    err = bpf_tc_hook_create(&hook);
    if (err && err != -EEXIST) {
        fprintf(stderr, "tc: failed to create clsact qdisc on %s: %s\n", ifname, strerror(-err));
        return err;
    }

    LIBBPF_OPTS(bpf_tc_opts, opts,
        .prog_fd  = bpf_program__fd(prog),
        .handle   = tc_filter_handle(name),
        .priority = TC_FILTER_PRIORITY,
        .flags    = BPF_TC_F_REPLACE,
    );
    err = bpf_tc_attach(&hook, &opts);
    if (err) {
        fprintf(stderr, "tc: failed to attach %s to %s %s: %s\n",
                name, ifname, tc_direction_str(dir), strerror(-err));
        return err;
    }
    return 0;
}

/*
 * Remove the filter tc_attach() installed for prog_name. A filter or interface
 * that is already gone counts as success. Returns 0 or a negative errno.
 */
static inline int tc_detach(const char *prog_name, const char *ifname,
                            enum bpf_tc_attach_point dir)
{
    int ifindex, err;

    ifindex = tc_ifindex(ifname);
    if (ifindex == -ENODEV)
        return 0;
    if (ifindex < 0) {
        fprintf(stderr, "tc: cannot resolve interface '%s': %s\n", ifname, strerror(-ifindex));
        return ifindex;
    }

    LIBBPF_OPTS(bpf_tc_hook, hook,
        .ifindex      = ifindex,
        .attach_point = dir,
    );
    LIBBPF_OPTS(bpf_tc_opts, opts,
        .handle   = tc_filter_handle(prog_name),
        .priority = TC_FILTER_PRIORITY,
    );
    err = bpf_tc_detach(&hook, &opts);
    if (err && err != -ENOENT) {
        fprintf(stderr, "tc: failed to detach %s from %s %s: %s\n",
                prog_name, ifname, tc_direction_str(dir), strerror(-err));
        return err;
    }
    return 0;
}

/* Attach skel->progs.prog_name; on failure, return the negative errno from the caller. */
#define ATTACH_TC(skel, prog_name, ifname, direction)                               \
    do {                                                                            \
        int tc_err_ = tc_attach((skel)->progs.prog_name, (ifname), (direction));    \
        if (tc_err_)                                                                \
            return tc_err_;                                                         \
    } while (0)

/*
 * Detach the filter for prog_name; evaluates to 0 or a negative errno.
 * skel is only used to check prog_name at compile time (it is not evaluated),
 * so this is safe to call after the skeleton has been destroyed.
 */
#define DETACH_TC(skel, prog_name, ifname, direction) \
    ((void)sizeof((skel)->progs.prog_name), tc_detach(#prog_name, (ifname), (direction)))

#define ATTACH_TC_INGRESS(skel, prog_name, ifname) ATTACH_TC(skel, prog_name, ifname, BPF_TC_INGRESS)
#define ATTACH_TC_EGRESS(skel, prog_name, ifname)  ATTACH_TC(skel, prog_name, ifname, BPF_TC_EGRESS)
#define DETACH_TC_INGRESS(skel, prog_name, ifname) DETACH_TC(skel, prog_name, ifname, BPF_TC_INGRESS)
#define DETACH_TC_EGRESS(skel, prog_name, ifname)  DETACH_TC(skel, prog_name, ifname, BPF_TC_EGRESS)

#endif // LIBBPF_TC_H__
