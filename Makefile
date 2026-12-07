APP = build/app
CC = clang

BPF_SRC = bpf/network/tc_monitor.bpf.c
BPF_OBJ = build/tc_monitor.bpf.o

SKEL_DIR = bpf/libbpf
SKEL = $(SKEL_DIR)/network.skel.h

SRCS = main/main.c handlers/packet_dump.c

# Rust: one crate (Cargo.toml) built as a static library and linked in like a
# C library. RUST_LIBS are the system libraries the Rust standard library
# needs (from `cargo rustc -- --print native-static-libs`).
RUST_SRCS = Cargo.toml $(wildcard handlers/*.rs)
RUST_TARGET_DIR = build/rust
RUST_LIB = $(RUST_TARGET_DIR)/release/libhandlers.a
RUST_LIBS = -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc

CFLAGS = -g -O2 -Wall -I$(SKEL_DIR) -I. -Ibpf -Ishared
LIBS = -lbpf -lelf -lz

.PHONY: all
all: $(APP)

$(RUST_LIB): $(RUST_SRCS)
	cargo build --release --target-dir $(RUST_TARGET_DIR)

$(APP): $(SKEL) $(SRCS) $(RUST_LIB)
	$(CC) $(CFLAGS) $(SRCS) $(RUST_LIB) $(LIBS) $(RUST_LIBS) -o $(APP)

vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

$(BPF_OBJ): $(BPF_SRC) vmlinux
	clang -g -O2 -target bpf -D__TARGET_ARCH_x86 \
		-I bpf -I bpf/network -I headers -Ishared \
		-c $(BPF_SRC) -o $(BPF_OBJ)

$(SKEL): $(BPF_OBJ)
	mkdir -p $(SKEL_DIR)
	bpftool gen skeleton $(BPF_OBJ) name network > $(SKEL)

# Interface to monitor, e.g. `make run IF=eth0`. Empty uses the app's default.
IF ?=

.PHONY: run
run: $(APP)
	sudo ./$(APP) $(IF)

.PHONY: clean
clean:
	rm -rf $(APP) $(BPF_OBJ) $(SKEL_DIR) bpf/vmlinux.h $(RUST_TARGET_DIR)