# Experimental eBPF build script for mcp-behave (Linux only)
CLANG ?= clang
CC ?= gcc
ARCH := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/')

CFLAGS := -O2 -g -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong
BPF_CFLAGS := -target bpf -D__TARGET_ARCH_$(ARCH) -O2 -g -Wall -Wextra

BUILD_DIR := build
VMLINUX_H := $(BUILD_DIR)/vmlinux.h
BPF_SRC := bpf/mcp_behave.bpf.c
BPF_OBJ := $(BUILD_DIR)/mcp_behave.bpf.o
COLLECTOR_BIN := $(BUILD_DIR)/mcp-behave-ebpf-collector
BARRIER_BIN := $(BUILD_DIR)/mcp-behave-ebpf-barrier
BTF_DUMPER := $(BUILD_DIR)/btf_dump_vmlinux

.PHONY: all clean asan

all: $(BPF_OBJ) $(COLLECTOR_BIN) $(BARRIER_BIN)

$(BARRIER_BIN): barrier.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@

asan: $(BPF_OBJ)
	$(CC) $(CFLAGS) -fsanitize=address,undefined -fno-omit-frame-pointer collector.c -lbpf -lelf -lz -o $(BUILD_DIR)/mcp-behave-ebpf-collector-asan

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BTF_DUMPER): btf_dump_vmlinux.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -lbpf -lelf -lz -o $@

$(VMLINUX_H): $(BTF_DUMPER)
	$(BTF_DUMPER) /sys/kernel/btf/vmlinux > $@

$(BPF_OBJ): $(BPF_SRC) bpf/mcp_behave.h $(VMLINUX_H) | $(BUILD_DIR)
	$(CLANG) $(BPF_CFLAGS) -I$(BUILD_DIR) -Ibpf -c $(BPF_SRC) -o $@

$(COLLECTOR_BIN): collector.c bpf/mcp_behave.h $(BPF_OBJ) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -DMCP_TRUSTED_BPF_SHA256=\"$$(sha256sum $(BPF_OBJ) | awk '{print $$1}')\" $< -lbpf -lelf -lz -o $@

clean:
	rm -rf $(BUILD_DIR)
