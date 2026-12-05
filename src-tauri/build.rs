fn main() {
    const APP_COMMANDS: &[&str] = &[
        "refresh_devices",
        "cancel_device_operation",
        "select_device",
        "clear_device_selection",
        "read_selected_device_metadata",
        "list_application_users",
        "read_application_inventory",
        "read_application_metadata",
        "read_application_permissions",
        "run_threat_scan",
    ];

    let attributes = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(APP_COMMANDS));
    tauri_build::try_build(attributes).expect("failed to build the Tauri application manifest");
}
