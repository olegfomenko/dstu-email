#!/bin/sh
# Builds the Rust library of the apps (protocol with its UniFFI surface, as a dylib), regenerates
# the Kotlin bindings into apps/bindings (not tracked), and copies the library into apps/resources,
# where the packaged apps take it from. Run before the Gradle build; run from anywhere.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
cargo rustc --release -p protocol --features ffi --lib --crate-type cdylib
cargo run -q --release -p protocol --features ffi --bin uniffi-bindgen -- generate \
    --library target/release/libprotocol.dylib --language kotlin --out-dir apps/bindings
case "$(uname -m)" in
    arm64) res=macos-arm64 ;;
    x86_64) res=macos-x64 ;;
    *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
mkdir -p "apps/resources/$res"
cp target/release/libprotocol.dylib "apps/resources/$res/"
echo "bindings in apps/bindings, library in apps/resources/$res"
