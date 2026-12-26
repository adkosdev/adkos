fn main() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/linker.ld");
    println!("cargo:rerun-if-changed={script}");
    let target = std::env::var("TARGET").unwrap_or_default();
    if target.ends_with("-none") {
        println!("cargo:rustc-link-arg-bins=-T{script}");
    }
    // `x86_64-unknown-none` links a static position-independent image by itself; for
    // `aarch64-unknown-none` the linker is asked to, so the loader can slide the image.
    if target == "aarch64-unknown-none" {
        println!("cargo:rustc-link-arg-bins=-pie");
        println!("cargo:rustc-link-arg-bins=--no-dynamic-linker");
    }
}
