CLANG ?= clang
BPFTOOL ?= bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

.PHONY: all clean vmlinux

all: fswatch.bpf.o

vmlinux:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

fswatch.bpf.o: fswatch.bpf.c fswatch_bpf_shared.h vmlinux
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -I. -c fswatch.bpf.c -o fswatch.bpf.o

clean:
	rm -f fswatch.bpf.o vmlinux.h
