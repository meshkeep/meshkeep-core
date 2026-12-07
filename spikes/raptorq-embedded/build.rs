fn main() {
    // Linker scripts per target; only emitted for the feature in use.
    println!("cargo:rerun-if-changed=nrf52-memory.x");
    if std::env::var("CARGO_FEATURE_NRF52").is_ok() {
        let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
        std::fs::copy("nrf52-memory.x", out.join("memory.x")).unwrap();
        println!("cargo:rustc-link-search={}", out.display());
        println!("cargo:rustc-link-arg-bins=-Tlink.x");
    }
    if std::env::var("CARGO_FEATURE_ESP32S3").is_ok() {
        println!("cargo:rustc-link-arg-bins=-Tlinkall.x");
    }
}
