#!/bin/bash
# build.sh — Build AetherScope payload + Zygote injection tool
# Updated from the original Week 4 stub to compile the real hook code
# (ssl_hook.c + ssl_hook_week16.c + x86_64_int3_hook.c) instead of the
# hello-world payload.c, while keeping zygote_inject.cpp UNCHANGED —
# it only ever references the embedded blob via the _binary_libpayload_so_*
# symbols objcopy generates, so none of its code needs to change as long
# as the output filename stays "libpayload.so".

set -e  # exit on any error

NDK_HOME="${ANDROID_NDK_HOME:-$HOME/android-ndk-r26d}"
CLANG="$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android33-clang"
CLANGPP="$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android33-clang++"

echo "[1/4] Checking NDK..."
if [ ! -f "$CLANG" ]; then
    echo "ERROR: NDK clang not found at $CLANG"
    echo "Set ANDROID_NDK_HOME or install NDK to ~/android-ndk-r26d"
    exit 1
fi
echo "      NDK OK: $CLANG"

echo "[2/4] Compiling AetherScope hook sources → libpayload.so..."
# CHANGED: payload.c -> ssl_hook.c + ssl_hook_week16.c + x86_64_int3_hook.c
# CHANGED: added -llog -ldl (the stub only needed stdio/unistd; the real
#          hook code uses __android_log_print and dlopen/dlsym)
"$CLANG" \
    -shared \
    -fPIC \
    -O2 \
    ssl_hook.c \
    ssl_hook_week16.c \
    x86_64_int3_hook.c \
    -llog \
    -ldl \
    -o libpayload.so
echo "      libpayload.so built ($(wc -c < libpayload.so) bytes)"

echo "[3/4] Embedding libpayload.so → payload_embedded.o..."
objcopy \
    --input-target binary \
    --output-target elf64-x86-64 \
    --binary-architecture i386:x86-64 \
    libpayload.so \
    payload_embedded.o

# Verify symbols were created correctly — these names MUST stay the same
# as before (they're derived from the filename "libpayload.so", which we
# kept unchanged) or zygote_inject.cpp's extern references break.
echo "      Embedded symbols:"
nm payload_embedded.o | grep _binary | awk '{print "        " $3}'

echo "[4/4] Compiling zygote_inject.cpp → zygote_inject..."
# UNCHANGED from the original — zygote_inject.cpp itself needs no edits,
# it just links whatever payload_embedded.o currently contains.
"$CLANGPP" \
    -O2 \
    -std=c++17 \
    zygote_inject.cpp \
    payload_embedded.o \
    -ldl \
    -static-libstdc++ \
    -o zygote_inject
echo "      zygote_inject built ($(wc -c < zygote_inject) bytes)"

echo ""
echo "═══════════════════════════════════════════"
echo " Build complete! (AetherScope hook payload)"
echo "═══════════════════════════════════════════"
echo ""
echo "Deploy to device:"
echo "  adb push zygote_inject /data/local/tmp/"
echo "  adb push aetherscope_offsets.cfg /data/local/tmp/   # if using runtime config"
echo "  adb shell chmod +x /data/local/tmp/zygote_inject"
echo ""
echo "Run (as root):"
echo "  adb shell /data/local/tmp/zygote_inject"
echo ""
echo "Then launch any app on the device."
echo "Check logcat for hook activity instead of the old proof files:"
echo "  adb logcat -s AetherScope:* AetherScope-INT3:*"