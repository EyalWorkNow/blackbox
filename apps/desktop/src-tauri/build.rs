fn main() {
    // Only our own commands exist in the app manifest; each must be granted
    // explicitly in capabilities/default.json.
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&["get_state", "take_document", "pick_file"]),
    ))
    .expect("tauri build script failed");
}
