fn main() {
    // With the names of the controls inside, for the tests. Not in the final program.
    let in_tests = std::env::var("PROFILE").is_ok_and(|p| p == "debug");
    let settings = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into())
        .with_debug_info(in_tests);
    slint_build::compile_with_config("ui/app.slint", settings)
        .expect("the interface does not compile");
    println!("cargo:rerun-if-changed=ui/icons/bitoxide.ico");
    if std::env::var("CARGO_CFG_WINDOWS").is_err() {
        return;
    }
    winresource::WindowsResource::new()
        .set_icon("ui/icons/bitoxide.ico")
        .set("ProductName", "Bitoxide")
        .set("FileDescription", "Bitoxide")
        .set("OriginalFilename", "bitoxide.exe")
        .set("LegalCopyright", "GPL-3.0-only")
        .compile()
        .expect("cannot set the icon");
}
