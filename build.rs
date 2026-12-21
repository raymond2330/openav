//! Build script: compiles the C++ byte-analysis module in `native/` when the
//! `native` feature is enabled (it is by default). See `native/README.md`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=native/src/byte_analysis.cpp");
    println!("cargo:rerun-if-changed=native/include/openav_native.h");

    // Cargo exposes enabled features to build scripts as CARGO_FEATURE_<NAME>.
    if std::env::var_os("CARGO_FEATURE_NATIVE").is_none() {
        return;
    }

    let mut build = cc::Build::new();
    build
        .cpp(true)
        .file("native/src/byte_analysis.cpp")
        .include("native/include")
        .warnings(true);

    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        build.flag("/std:c++17");
    } else {
        build.flag("-std=c++17");
    }

    build.compile("openav_native");
}
