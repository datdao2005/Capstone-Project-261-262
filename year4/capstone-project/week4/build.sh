#!/bin/bash
# build.sh — Build Week 4 Zygote injection tool
# Run from the directory containing this script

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

echo "[2/4] Compiling payload.c → libpayload.so..."
"$CLANG" \
    -shared \
    -fPIC \
    -O2 \
    payload.c \
    -o libpayload.so
echo "      libpayload.so built ($(wc -c < libpayload.so) bytes)"

echo "[3/4] Embedding libpayload.so → payload_embedded.o..."
objcopy \
    --input-target binary \
    --output-target elf64-x86-64 \
    --binary-architecture i386:x86-64 \
    libpayload.so \
    payload_embedded.o

# Verify symbols were created correctly
echo "      Embedded symbols:"
nm payload_embedded.o | grep _binary | awk '{print "        " $3}'

echo "[4/4] Compiling zygote_inject.cpp → zygote_inject..."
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
echo " Build complete!"
echo "═══════════════════════════════════════════"
echo ""
echo "Deploy to device:"
echo "  adb push zygote_inject /data/local/tmp/"
echo "  adb push libpayload.so /data/local/tmp/"
echo "  adb shell chmod +x /data/local/tmp/zygote_inject"
echo ""
echo "Run (as root):"
echo "  adb shell /data/local/tmp/zygote_inject"
echo ""
echo "Then launch any app on the device."
echo "Check for proof files:"
echo "  adb shell ls /data/local/tmp/injected_*.txt"
echo "  adb shell cat /data/local/tmp/injected_*.txt"