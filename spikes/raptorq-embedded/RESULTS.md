# raptorq embedded build spike

Issue: meshkeep/meshkeep-spec#34. Crate under test: `raptorq` 2.0.2 (Apache-2.0, pinned with `=2.0.2`). Toolchains: stable rustc 1.100.1 for nRF52; Espressif `esp` toolchain (rustc 1.97.0-nightly, `-Zbuild-std=core,alloc`) for ESP32-S3. Nothing was run on hardware. Numbers come from CI run 47932334194 on branch `raptorq-spike`.

## Summary

- `raptorq` builds `no_std` with `alloc` as published: `default-features = false` is enough. No patch or fork needed.
- Both targets build and link: `thumbv7em-none-eabihf` and `xtensa-esp32s3-none-elf`.
- Encode then decode with 50% of source packets dropped round-trips for K=4,T=90 and K=32,T=148 (checked on the 64-bit and 32-bit host; the target binaries were not executed).
- Peak heap for K=32,T=148 with loss is about 100 KB on a 32-bit target. That is the figure that decides whether it fits.

## Code size and RAM

The test binary holds the encoder, the decoder, both cases and the allocator. `opt-level = "s"`, fat LTO, `panic = "abort"`. Heap is a 192 KiB static array and is subtracted from `.bss` below.

| Section | nRF52 (thumbv7em) | ESP32-S3 (xtensa) |
|---|---|---|
| Flash code (`.text`, plus `.rwtext` and `.vectors` on ESP) | 57304 (+1024 vector table) | 71153 (+5268 rwtext, +1024 vectors) |
| `.rodata` | 83896 | 85072 |
| `.data` | 0 | 1384 |
| `.bss` excluding heap | 32 | 124 |
| Flash image total (text + rodata + data) | 142224 | about 163900 |
| Static RAM (data + bss excluding heap) | 32 | 1508 (about 7.8 KB with IRAM `.rwtext` and `.vectors`) |

Notes on the ESP32-S3 column: it includes `esp-hal` initialisation, so part of the difference from nRF52 is HAL, not RaptorQ. `.rotext_dummy`, `.rwdata_dummy` and `.stack` are linker placeholders and are left out. `.rwtext` is code the linker places in IRAM.

`.rodata` is dominated by the 64 KiB GF(256) multiply table (`octet::OCTET_MUL`) plus two 8 KiB nibble tables; the RFC 6330 index tables are about 13 KB.

## Peak heap (counting allocator, host, byte counts)

Peak is measured over one encode and one decode held at the same time, The decoder dominates the peak, so a decode-only build saves little (not measured separately). "Loss" means the first K/2 source packets are dropped and K repair packets are added. The 32-bit column is the one to use for the targets; it is the same binary logic built for `i686-unknown-linux-gnu`.

| Case | Loss | 64-bit peak | 32-bit peak |
|---|---|---|---|
| K=4, T=90 | none | 65243 | 33910 |
| K=4, T=90 | 2 of 4 | 72636 | 40036 |
| K=32, T=148 | none | 137492 | 77404 |
| K=32, T=148 | 16 of 32 | 169256 | 102432 |

Peak live bytes is a lower bound on the heap a first-fit allocator needs; the spike uses 192 KiB. Nothing was run on target. nRF52840 has 256 KiB RAM, ESP32-S3 has 512 KiB.

## RFC 6330 coverage (ADR 0019)

From reading the source and the `rfc6330` host check (all round trips pass in CI):

- K' up to 56403: `MAX_SOURCE_SYMBOLS_PER_BLOCK = 56403` and the full 477-row systematic index table are present. Round trip at K'=56403 (T=4) passes on the host.
- Z (source blocks, up to 255): `ObjectTransmissionInformation::new(F, T, Z, N, Al)` takes all five parameters; Z=2 and Z=3 round trip.
- N (sub-blocks): supported in encoder and decoder (`unpack_sub_blocks`); N=2 and N=4 round trip.
- Al (alignment): any Al that divides T is accepted; Al=1, 4 and 8 round trip.
- The crate asserts the RFC's `ceil(ceil(F/T)/Z) <= K'_max` and the errata bound on F.

Not verified here: byte-for-byte interoperability with another RFC 6330 implementation, and the RFC's own test vectors. Those need a separate check before the wire format is frozen. The crate is Apache-2.0 while this repository is MIT: compatible, but the firmware needs the Apache notice.

## Reproduce

Host (peak heap and RFC coverage):

    cd spikes/raptorq-embedded
    cargo run --release --features host --bin host
    cargo run --release --features host --bin host --target i686-unknown-linux-gnu   # needs gcc-multilib
    cargo run --release --features host --bin rfc6330 -- --max

nRF52:

    rustup target add thumbv7em-none-eabihf
    cargo build --release --features nrf52 --bin nrf52 --target thumbv7em-none-eabihf
    llvm-size -A target/thumbv7em-none-eabihf/release/nrf52

ESP32-S3 (needs `espup install` first):

    cargo +esp build --release --features esp32s3 --bin esp32s3 --target xtensa-esp32s3-none-elf -Zbuild-std=core,alloc
    llvm-size -A target/xtensa-esp32s3-none-elf/release/esp32s3

CI: `.github/workflows/raptorq-spike.yml` runs all of this on push.

## Not done

- No run on hardware, so no on-target heap peak or timing.
- Heap peak is measured on the host, not on the target allocator.
- No interop or RFC test vector check.
- Decode-only and encode-only binaries were not built separately.

## Provisional on-radio limits

Heap tracks K, barely T. One block at a time: ESP32-S3 K<=32, T<=148; nRF52840 K<=8, T<=148 (provisional until MeshCore free heap is measured on a real build).
