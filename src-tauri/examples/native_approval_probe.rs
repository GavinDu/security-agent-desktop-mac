//! Isolated synthetic workspace fixture, never starts the production agent.
#[cfg(target_os = "macos")]
fn main() {
    let root = tempfile::tempdir().expect("Create isolated approval fixture");
    let code = security_agent_desktop_mac::run_native_approval_probe(
        tauri::generate_context!(),
        root.path(),
    );
    drop(root);
    std::process::exit(code);
}

#[cfg(not(target_os = "macos"))]
fn main() {
    panic!("Approval WebKit probe requires macOS");
}
