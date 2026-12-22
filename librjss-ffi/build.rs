fn main() {
    let crate_dir =
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set by Cargo");
    let include_dir = std::path::Path::new(&crate_dir).join("include");

    std::fs::create_dir_all(&include_dir).expect("failed to create librjss-ffi/include directory");

    cbindgen::Builder::new()
        .with_crate(&crate_dir)
        .with_language(cbindgen::Language::C)
        .with_include_guard("LIBRJSS_FFI_H")
        .with_documentation(true)
        .with_cpp_compat(true)
        .generate()
        .expect("cbindgen failed to generate librjss.h")
        .write_to_file(include_dir.join("librjss.h"));

    println!("cargo:rerun-if-changed=src/lib.rs");
    println!("cargo:rerun-if-changed=src/api.rs");
    println!("cargo:rerun-if-changed=src/client.rs");
    println!("cargo:rerun-if-changed=src/handler.rs");
    println!("cargo:rerun-if-changed=cbindgen.toml");
}
