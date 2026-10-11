CLANG   := clang
BPFTOOL := ~/cf-android14/bpftool/src/bpftool
ARCH_DEFINE := -D__TARGET_ARCH_x86

all: tracerpid

tracerpid.bpf.o: tracerpid.bpf.c vmlinux.h
	$(CLANG) -g -O2 -target bpf $(ARCH_DEFINE) -c tracerpid.bpf.c -o tracerpid.bpf.o

tracerpid.skel.h: tracerpid.bpf.o
	$(BPFTOOL) gen skeleton tracerpid.bpf.o > tracerpid.skel.h

tracerpid: tracerpid.c tracerpid.skel.h
	$(CLANG) -static tracerpid.c -lbpf -lelf -lz -lzstd -o tracerpid

clean:
	rm -f tracerpid.bpf.o tracerpid.skel.h tracerpid

.PHONY: all clean