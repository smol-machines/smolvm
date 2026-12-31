fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
        && std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
    {
        println!("cargo:rerun-if-changed=native");
        cc::Build::new()
            .file("native/vmm-memory.c")
            .compile("smol_nvidia");
    }
}
