// Windows resources: the VirtualCraft icon (assets\virtualcraft.ico, made by
// assets\make-images.ps1) and version information.
fn main() {
    println!("cargo:rerun-if-changed=../../assets/virtualcraft.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/virtualcraft.ico");
        res.set("ProductName", "VirtualCraft");
        res.set("FileDescription", "VirtualCraft command line");
        res.compile().expect("Windows resources (rc.exe from the Windows SDK)");
    }
}
