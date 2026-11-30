#include "packet_dump.h"


static void print_hex_dump(const __u8 *buf, __u32 len) {
    for (__u32 i = 0; i < len; i += 16) {
        /* Print offset */
        printf("  %04x:  ", i);

        /* Print hex bytes (grouped in 8s for readability) */
        for (__u32 j = 0; j < 16; j++) {
            if (i + j < len) {
                printf("%02x ", buf[i + j]);
            } else {
                printf("   ");
            }
            if (j == 7) printf(" ");
        }

        printf(" |");

        /* Print ASCII representation */
        for (__u32 j = 0; j < 16; j++) {
            if (i + j < len) {
                __u8 c = buf[i + j];
                putchar(isprint(c) ? c : '.');
            } else {
                putchar(' ');
            }
        }
        printf("|\n");
    }
}

int handle_packet(void *ctx, void *data, size_t size) {
    /* Safety check against undersized ring/perf buffer events */
    if (size < sizeof(struct packet) - MAX_PACKET_LEN) {
        fprintf(stderr, "[ERROR] Corrupt event size: %zu bytes\n", size);
        return 0;
    }

    const struct packet *e = data;

    const char *dir_str = (e->direction == PACKET_DIR_INGRESS) ? "IN  (Ingress)" :
                          (e->direction == PACKET_DIR_EGRESS)  ? "OUT (Egress)"  : "UNKNOWN";

    printf("\n================ [ PACKET EVENT ] ================\n");
    printf("Direction : %s\n", dir_str);
    printf("Length    : %u bytes\n", e->length);
    printf("Payload Dump:\n");

    /* Clamp payload printing to the actual payload size captured */
    __u32 dump_len = e->length < MAX_PACKET_LEN ? e->length : MAX_PACKET_LEN;
    print_hex_dump(e->data, dump_len);

    printf("==================================================\n");

    return 0;
}


