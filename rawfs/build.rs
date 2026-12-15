//! Build script.
//!
//! Embeds the Windows resources of the executable — the icon, the version
//! information (1.0.0.0) and the application manifest (per-monitor DPI
//! awareness, long paths, and administrator rights required at start:
//! physical disks cannot be opened without them) — compiled from `app.rc`
//! by the `embed-resource` crate: `rc.exe` (Visual Studio or the Windows
//! SDK) on MSVC, `windres` on GNU.
//!
//! The manifest is required, so a machine without a resource compiler stops
//! the build with an error instead of producing an executable that does not
//! ask for administrator rights. `RAWFS_SKIP_RESOURCES=1` skips this step
//! (an executable without icon and manifest, for checks only). On every
//! other target the script does nothing.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    for f in ["build.rs", "app.rc", "app.manifest", "resources/icon.ico"] {
        println!("cargo:rerun-if-changed={f}");
    }
    println!("cargo:rerun-if-env-changed=RAWFS_SKIP_RESOURCES");
    if std::env::var_os("RAWFS_SKIP_RESOURCES").is_some() {
        println!("cargo:warning=RAWFS_SKIP_RESOURCES set: no icon, version or manifest");
        return;
    }
    embed_resource::compile("app.rc", embed_resource::NONE)
        .manifest_required()
        .expect("could not embed the Windows resources (app.rc)");
}
