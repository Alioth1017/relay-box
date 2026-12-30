fn main() {
    println!("cargo:rerun-if-env-changed=RELAY_UPDATER_PUBKEY");
    tauri_build::build()
}
