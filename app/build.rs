fn main() {
    // Con los nombres de los controles dentro, para las pruebas. No en el programa final.
    let en_pruebas = std::env::var("PROFILE").is_ok_and(|p| p == "debug");
    let ajustes = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into())
        .with_debug_info(en_pruebas);
    slint_build::compile_with_config("ui/app.slint", ajustes).expect("no compila la interfaz");
    println!("cargo:rerun-if-changed=ui/iconos/bitoxide.ico");
    if std::env::var("CARGO_CFG_WINDOWS").is_err() {
        return;
    }
    winresource::WindowsResource::new()
        .set_icon("ui/iconos/bitoxide.ico")
        .set("ProductName", "Bitoxide")
        .set("FileDescription", "Bitoxide")
        .set("OriginalFilename", "bitoxide.exe")
        .set("LegalCopyright", "GPL-3.0-only")
        .compile()
        .expect("no se puede poner el icono");
}
