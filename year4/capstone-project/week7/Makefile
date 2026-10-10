CLANG := clang
BPFTOOL := ~/cf-android14/bpftool/src/bpftool
ARCH_DEFINE := -D__TARGET_ARCH_x86

all: maps_filter

maps_filter.bpf.o: maps_filter.bpf.c vmlinux.h
	$(CLANG) -g -O2 -target bpf $(ARCH_DEFINE) -c maps_filter.bpf.c -o maps_filter.bpf.o

maps_filter.skel.h: maps_filter.bpf.o
	$(BPFTOOL) gen skeleton maps_filter.bpf.o > maps_filter.skel.h

maps_filter: maps_filter.c maps_filter.skel.h
	$(CLANG) -static maps_filter.c -lbpf -lelf -lz -lzstd -o maps_filter

clean:
	rm -f maps_filter.bpf.o maps_filter.skel.h maps_filter

.PHONY: all clean