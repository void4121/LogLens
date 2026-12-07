use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/favicon.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let icon = Path::new("assets/favicon.ico")
        .canonicalize()
        .expect("assets/favicon.ico is required to build the Windows executable icon");
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo"));
    let rc_path = out_dir.join("loglens-icon.rc");
    let res_path = out_dir.join("loglens-icon.res");
    let icon_path = icon
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    fs::write(&rc_path, format!("1 ICON \"{icon_path}\"\r\n"))
        .expect("could not write Windows resource script");

    let compiler = find_resource_compiler().expect(
        "could not find rc.exe; install the Windows SDK (included with Visual Studio Build Tools)",
    );
    let result = Command::new(&compiler)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_path)
        .output()
        .unwrap_or_else(|e| panic!("could not run {}: {e}", compiler.display()));
    if !result.status.success() {
        panic!(
            "Windows resource compilation failed:\n{}",
            String::from_utf8_lossy(&result.stdout).to_string()
                + &String::from_utf8_lossy(&result.stderr)
        );
    }
    println!("cargo:rustc-link-arg-bins={}", res_path.display());
}

fn find_resource_compiler() -> Option<PathBuf> {
    if let Some(path) = env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join("rc.exe"))
        .find(|path| path.is_file())
    {
        return Some(path);
    }

    let sdk_root = env::var_os("ProgramFiles(x86)")
        .map(PathBuf::from)?
        .join("Windows Kits")
        .join("10")
        .join("bin");
    let mut versions: Vec<PathBuf> = fs::read_dir(sdk_root)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    versions.sort();
    versions
        .into_iter()
        .rev()
        .map(|version| version.join("x64").join("rc.exe"))
        .find(|path| path.is_file())
}
