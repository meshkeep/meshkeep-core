#!/usr/bin/env bash
# Builds the firmware-profile static library and links the C ABI test against
# it with the system C compiler. Run from anywhere; CC overrides the compiler.
set -euo pipefail
cd "$(dirname "$0")/../../../.."
cargo ${RUST_TOOLCHAIN:+"+$RUST_TOOLCHAIN"} build -p meshkeep-ffi --profile firmware
out="${CARGO_TARGET_DIR:-target}"
${CC:-cc} -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror \
    -Icrates/meshkeep-ffi/include -Icrates/meshkeep-ffi/tests/c \
    crates/meshkeep-ffi/tests/c/test.c "$out/firmware/libmeshkeep_ffi.a" \
    -o "$out/meshkeep-ffi-c-test"
"$out/meshkeep-ffi-c-test"
