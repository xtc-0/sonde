// sock_map.bpf.h  (BPF side only)
#ifndef SOCK_MAP_BPF_H
#define SOCK_MAP_BPF_H

#include <bpf/bpf_helpers.h>
#include "packet_types.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} packet_ringbuffer SEC(".maps") __attribute__((weak));

#endif