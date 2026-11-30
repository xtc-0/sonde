#ifndef PACKET_DUMP_H
#define PACKET_DUMP_H

#include <stdio.h>
#include <ctype.h>
#include <linux/types.h>
#include "events/events_net.h"


int handle_packet(void *ctx, void *data, size_t size);


#endif // PACKET_DUMP_H