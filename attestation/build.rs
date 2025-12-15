use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rustc-link-lib=tdx_attest");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=tdx_attest.h");

    let crate_dir = env::var("CARGO_MANIFEST_DIR").unwrap();

    let bindings = bindgen::Builder::default()
        .header_contents("wrapper.h", "#include \"tdx_attest.h\"")
        .clang_arg(format!("-I{}", crate_dir))
        .derive_default(true)
        .derive_debug(true)
        .derive_copy(true)
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .generate()
        .expect("Unable to generate bindings");

    let out_path = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out_path.join("bindings.rs"))
        .expect("Couldn't write bindings!");
}
