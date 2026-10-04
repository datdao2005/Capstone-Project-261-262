# Week 5 practice build.
# Requires: clang, llvm, libbpf-dev, bpftool (host-built static binary works fine)
# and vmlinux.h generated from your Cuttlefish device, copied into this directory.
#
# Target arch note: this project targets the Cuttlefish vsoc_x86_64 device,
# hence __TARGET_ARCH_x86. If you later move to an arm64 phone, change this
# to __TARGET_ARCH_arm64 and regenerate vmlinux.h from that device's BTF.

CLANG := clang
BPFTOOL := ~/cf/bpftool/src/bpftool
ARCH_DEFINE := -D__TARGET_ARCH_x86

all: counter

counter.bpf.o: counter.bpf.c vmlinux.h
	$(CLANG) -g -O2 -target bpf $(ARCH_DEFINE) -c counter.bpf.c -o counter.bpf.o

counter.skel.h: counter.bpf.o
	$(BPFTOOL) gen skeleton counter.bpf.o > counter.skel.h

counter: counter.c counter.skel.h
	$(CLANG) -static counter.c -lbpf -lelf -lz -lzstd -o counter

clean:
	rm -f counter.bpf.o counter.skel.h counter

.PHONY: all clean