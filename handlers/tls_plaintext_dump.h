#ifndef TLS_PLAINTEXT_DUMP_H
#define TLS_PLAINTEXT_DUMP_H

#include <stdio.h>
#include <ctype.h>
#include <linux/types.h>
#include "events/events_net.h"


int handle_tls_plaintext(void *ctx, void *data, size_t size);

#endif // TLS_PLAINTEXT_DUMP_H