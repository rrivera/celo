//! Build script for `celo-ui`.
//!
//! Tracks changes to the shared logo assets and, on Windows targets, embeds
//! `assets/celo.ico` and PE version metadata into `celo-ui.exe` so Explorer,
//! shortcuts, and Task Manager display the Celo icon.

fn main() {
    println!("cargo:rerun-if-changed=../assets/celo.ico");
    println!("cargo:rerun-if-changed=../assets/celo.svg");
    println!("cargo:rerun-if-env-changed=CELO_RELEASE_VERSION");

    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let icon_path = std::path::Path::new("../assets/celo.ico");
        if icon_path.exists() {
            let mut res = winresource::WindowsResource::new();
            res.set_icon("../assets/celo.ico");
            res.set("ProductName", "Celo");
            res.set("CompanyName", "Ruben Rivera");
            res.set("FileDescription", "Celo Desktop GUI");
            if let Ok(ver) = std::env::var("CELO_RELEASE_VERSION")
                && !ver.trim().is_empty()
            {
                res.set("ProductVersion", ver.trim());
            }
            if let Err(err) = res.compile() {
                panic!("failed to compile Windows resources: {err}");
            }
        }
    }
}
