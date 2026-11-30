fn main() {
    // Only our own commands exist in the app manifest; each must be granted
    // explicitly in capabilities/default.json.
    let attrs = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(&[
            "get_state",
            "take_document",
            "pick_file",
            "sign_out",
            "enroll_device",
            "load_catalog",
            "upload_document",
            "open_remote",
            "get_settings",
            "pick_ca_file",
            "save_settings",
        ]))
        // tauri-build embeds the Windows app manifest (Common Controls v6)
        // into the main binary only; test and example executables that link
        // the app then fail to start with STATUS_ENTRYPOINT_NOT_FOUND. Embed
        // the same manifest into every linked target instead (below).
        .windows_attributes(tauri_build::WindowsAttributes::new_without_app_manifest());
    tauri_build::try_build(attrs).expect("tauri build script failed");

    let windows_msvc = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if windows_msvc {
        let manifest = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("windows-app-manifest.xml");
        println!("cargo:rerun-if-changed={}", manifest.display());
        println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());
        // Fail the link instead of silently shipping without the manifest.
        println!("cargo:rustc-link-arg=/WX");
    }
}
