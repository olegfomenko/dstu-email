#!/bin/sh
# Builds the Rust library of the Android app (protocol with its UniFFI surface) for arm64-v8a, the
# one Android ABI the spec supports, and copies it with the token's libsisp11.so into the app's
# jniLibs. The Kotlin bindings are the ones build-rust.sh generates into apps/bindings. Needs the
# Android NDK (ANDROID_NDK_HOME, else the newest under ~/Library/Android/sdk/ndk) and cargo-ndk.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
    ndk=$(ls -d "$HOME"/Library/Android/sdk/ndk/* 2>/dev/null | sort -V | tail -n 1)
    [ -n "$ndk" ] || { echo "set ANDROID_NDK_HOME to the Android NDK" >&2; exit 1; }
    export ANDROID_NDK_HOME="$ndk"
fi
# API 29: the first with TLS 1.3 and the TLS exporter the app's authentication needs
cargo ndk -t arm64-v8a -P 29 rustc --release -p protocol --features ffi --lib --crate-type cdylib
out=apps/android/src/main/jniLibs/arm64-v8a
mkdir -p "$out"
cp target/aarch64-linux-android/release/libprotocol.so third_party/sisp11/lib/android-arm64-v8a/libsisp11.so "$out/"
echo "libraries in $out"
