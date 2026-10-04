# Week 6 build. Same pattern as Week 5 — adjust BPFTOOL to your built binary:
#   make BPFTOOL=/home/d4t/cf/bpftool/src/bpftool
#
# Target: Cuttlefish vsoc_x86_64 (__TARGET_ARCH_x86). Copy your vmlinux.h
# into this directory before building.

CLANG := clang
BPFTOOL := ~/cf/bpftool/src/bpftool
ARCH_DEFINE := -D__TARGET_ARCH_x86

all: proc_watch

proc_watch.bpf.o: proc_watch.bpf.c vmlinux.h
	$(CLANG) -g -O2 -target bpf $(ARCH_DEFINE) -c proc_watch.bpf.c -o proc_watch.bpf.o

proc_watch.skel.h: proc_watch.bpf.o
	$(BPFTOOL) gen skeleton proc_watch.bpf.o > proc_watch.skel.h

proc_watch: proc_watch.c proc_watch.skel.h
	$(CLANG) -static proc_watch.c -lbpf -lelf -lz -lzstd -o proc_watch

clean:
	rm -f proc_watch.bpf.o proc_watch.skel.h proc_watch

.PHONY: all clean