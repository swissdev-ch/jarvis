fn main() {
    #[cfg(target_os = "windows")]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/jarvis.ico");
        res.set("ProductName", "J.A.R.V.I.S.");
        res.set(
            "FileDescription",
            "J.A.R.V.I.S. Sandboxed OLED Live-Coding Holo-Canvas",
        );
        res.set("CompanyName", "SwissDev");
        if let Err(err) = res.compile() {
            println!("cargo:warning=failed to embed Windows icon resource: {err}");
        }
    }
}
