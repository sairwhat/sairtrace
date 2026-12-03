fn main() {
    const APP_COMMANDS: &[&str] = &[
        "refresh_devices",
        "cancel_device_operation",
        "select_device",
        "clear_device_selection",
        "read_selected_device_metadata",
    ];

    let attributes = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(APP_COMMANDS));
    tauri_build::try_build(attributes).expect("failed to build the Tauri application manifest");
}
