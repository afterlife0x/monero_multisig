#!/bin/bash
# Build the SDK static archive for the current Xcode target, or from a terminal.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd -P)
platform=${PLATFORM_NAME:-iphoneos}
architectures=${ARCHS:-arm64}
configuration=${CONFIGURATION:-Release}
output=${1:-${BUILT_PRODUCTS_DIR:-$root/rust/target/ios/$platform/$configuration}}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-${TARGET_TEMP_DIR:-$root/rust/target}/multisig-cargo}

# Xcode does not necessarily inherit the developer's interactive shell PATH.
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
cd "$root/rust"
if command -v rustup >/dev/null 2>&1; then
  cargo=$(rustup which cargo)
  export RUSTC
  RUSTC=$(rustup which rustc)
  sysroot=$("$RUSTC" --print sysroot)
  export DYLD_FALLBACK_LIBRARY_PATH="$sysroot/lib${DYLD_FALLBACK_LIBRARY_PATH:+:$DYLD_FALLBACK_LIBRARY_PATH}"
else
  cargo=$(command -v cargo)
fi

case "$configuration" in
  Debug*) profile=debug ;;
  Release*|Profile*) profile=release ;;
  *) echo "Unsupported configuration $configuration" >&2; exit 2 ;;
esac
export SDKROOT
SDKROOT=$(xcrun --sdk "$platform" --show-sdk-path)
mkdir -p "$output" "$CARGO_TARGET_DIR"
output=$(cd "$output" && pwd -P)
work=$(mktemp -d "$output/.multisig.XXXXXX")
trap 'rm -rf "$work"' EXIT
archives=()
for arch in $architectures; do
  case "$platform/$arch" in
    iphoneos/arm64) target=aarch64-apple-ios ;;
    iphonesimulator/arm64) target=aarch64-apple-ios-sim ;;
    iphonesimulator/x86_64) target=x86_64-apple-ios ;;
    *) echo "Unsupported target $platform/$arch" >&2; exit 2 ;;
  esac
  # curve25519-dalek 4.1.3, pinned by monero-oxide, compiles an AVX-512 backend
  # on x86_64 with a nightly compiler (RUSTSEC-2026-0620, fixed only in 5.1).
  # The serial backend leaves it out whatever toolchain is installed.
  key=$(echo "${target//-/_}" | tr '[:lower:]' '[:upper:]')
  export "CARGO_TARGET_${key}_RUSTFLAGS=--cfg curve25519_dalek_backend=\"serial\""
  args=(build --locked --target "$target" --package monero_multisig_ffi)
  if [[ "$profile" == release ]]; then args+=(--release); fi
  "$cargo" "${args[@]}"
  archives+=("$CARGO_TARGET_DIR/$target/$profile/libmonero_multisig_ffi.a")
done
if [[ ${#archives[@]} -eq 1 ]]; then
  cp "${archives[0]}" "$work/libmonero_multisig_ffi.a"
else
  xcrun lipo -create "${archives[@]}" -output "$work/libmonero_multisig_ffi.a"
fi
mv -f "$work/libmonero_multisig_ffi.a" "$output/libmonero_multisig_ffi.a"
echo "Built $platform $architectures $profile"
