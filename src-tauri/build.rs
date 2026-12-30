fn main() {
    println!("cargo:rustc-env=SGDEMO_TARGET={}", std::env::var("TARGET").unwrap());
    tauri_build::build()
}
