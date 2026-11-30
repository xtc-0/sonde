#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <bpf/libbpf.h>
#include "libbpf/libbpf_tc.h"
#include "events/events_net.h"
#include "network.skel.h"
#include "handlers/packet_dump.h"

/* Default interface when none is given on the command line (usage: app [ifname]). */
#ifndef IFNAME
#define IFNAME "wlp5s0"
#endif

static volatile sig_atomic_t exiting = 0;
static void sig_handler(int sig) {
    exiting = 1;
}



int main(int argc, char* argv[]) {

	signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    const char *ifname = argc > 1 ? argv[1] : IFNAME;
    struct ring_buffer *rb = NULL;
    int err = 0;

    struct network *skel = network__open_and_load();
    if (!skel) {
        fprintf(stderr, "Failed to open and load BPF skeleton\n");
        return 1;
    }

    err = tc_attach(skel->progs.trace_egress, ifname, BPF_TC_EGRESS);
    if (err)
        goto cleanup;
    err = tc_attach(skel->progs.trace_ingress, ifname, BPF_TC_INGRESS);
    if (err)
        goto cleanup;

    rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_packet, NULL, NULL);
    if (!rb) {
        err = -errno;
        fprintf(stderr, "Failed to create ring buffer: %s\n", strerror(errno));
        goto cleanup;
    }

    while (!exiting) {
        err = ring_buffer__poll(rb, 100);
        if (err < 0 && err != -EINTR) {
            fprintf(stderr, "Error polling ring buffer: %d\n", err);
            break;
        }
    }

cleanup:
    /* Detaching a filter that was never attached is a no-op, so detach both. */
    DETACH_TC_INGRESS(skel, trace_ingress, ifname);
    DETACH_TC_EGRESS(skel, trace_egress, ifname);
    ring_buffer__free(rb);
    network__destroy(skel);

    return (err < 0 && err != -EINTR) ? 1 : 0;
}
