#!/usr/bin/env bash
# Build the native bridge for an Android jniLibs directory.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd -P)
output=${1:-"$root/rust/target/android"}
if [[ $# -gt 0 ]]; then shift; fi
if [[ $# -eq 0 ]]; then set -- arm64-v8a x86_64; fi
ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}
case "$(uname -s)" in
  Darwin) host=darwin-x86_64 ;;
  Linux) host=linux-x86_64 ;;
  *) echo "Use a macOS or Linux Android NDK" >&2; exit 2 ;;
esac
bin="$ndk/toolchains/llvm/prebuilt/$host/bin"
if [[ ! -x "$bin/llvm-readelf" ]]; then
  echo "Set ANDROID_NDK_HOME to an installed NDK (r28 or newer)" >&2
  exit 2
fi
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$root/rust/target"}
library=libmonero_multisig_ffi.so
mkdir -p "$output"
work=$(mktemp -d "$output/.android.XXXXXX")
trap 'rm -rf "$work"' EXIT
for abi in "$@"; do
  case "$abi" in
    arm64-v8a) target=aarch64-linux-android ;;
    armeabi-v7a) target=armv7-linux-androideabi ;;
    x86_64) target=x86_64-linux-android ;;
    *) echo "Unsupported ABI $abi" >&2; exit 2 ;;
  esac
  if [[ -d "$work/$abi" ]]; then echo "Duplicate ABI $abi" >&2; exit 2; fi
  prefix=${target/armv7-linux-androideabi/armv7a-linux-androideabi}
  compiler="$bin/${prefix}24-clang"
  key=${target//-/_}
  # curve25519-dalek 4.1.3, pinned by monero-oxide, compiles an AVX-512 backend
  # on x86_64 with a nightly compiler (RUSTSEC-2026-0620, fixed only in 5.1).
  # The serial backend leaves it out whatever toolchain is installed.
  dalek_backend='--cfg curve25519_dalek_backend="serial"'
  cargo_key=$(echo "$key" | tr '[:lower:]' '[:upper:]')
  env "CC_$key=$compiler" "AR_$key=$bin/llvm-ar" \
      "CARGO_TARGET_${cargo_key}_LINKER=$compiler" \
      "CARGO_TARGET_${cargo_key}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-soname,$library $dalek_backend" \
      cargo build --manifest-path "$root/rust/Cargo.toml" --locked --release \
        --target "$target" --package monero_multisig_ffi
  mkdir -p "$work/$abi"
  "$bin/llvm-strip" --strip-debug "$CARGO_TARGET_DIR/$target/release/$library" -o "$work/$abi/$library"
  "$bin/llvm-readelf" --program-headers --wide "$work/$abi/$library" |
    awk '$1 == "LOAD" { seen = 1; if ($NF !~ /^0x([4-9a-fA-F][0-9a-fA-F]{3}|[1-9a-fA-F][0-9a-fA-F]{4,})$/) exit 1 } END { if (!seen) exit 1 }'
done
for abi in "$@"; do
  mkdir -p "$output/$abi"
  mv -f "$work/$abi/$library" "$output/$abi/$library"
done
