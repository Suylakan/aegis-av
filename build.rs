fn main() {
    println!("cargo:rerun-if-changed=assets/aegis_logo.ico");
    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/aegis_logo.ico");
        res.compile().expect("Failed to embed Windows icon resource");
    }
}
