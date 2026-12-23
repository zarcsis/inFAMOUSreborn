//! Finding and preparing the tools the build needs: local Python via `uv` (in `.installer/python`
//! and `.installer/venv`), Visual Studio's developer environment with clang-cl, CMake and Ninja.

use crate::bail;
use crate::util::{self, Ctx, Result};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------------------------
// Python
// ---------------------------------------------------------------------------------------------

/// A Python interpreter: program plus leading args (`py -3`).
#[derive(Clone, Debug)]
pub struct Py {
    pub prog: Vec<String>,
}

impl Py {
    pub fn cmd(&self) -> Command {
        let mut c = Command::new(&self.prog[0]);
        c.args(&self.prog[1..]);
        c
    }
    fn version(&self) -> Option<(u32, u32)> {
        let out = util::capture(
            self.cmd()
                .args(["-c", "import sys;print('%d.%d'%sys.version_info[:2])"]),
        )?;
        let mut it = out.trim().split('.').map(|x| x.parse::<u32>().ok());
        Some((it.next()??, it.next()??))
    }
}

pub fn find_python(explicit: Option<&Path>, min: (u32, u32)) -> Result<(Py, (u32, u32))> {
    let mut cands: Vec<Vec<String>> = Vec::new();
    if let Some(p) = explicit {
        cands.push(vec![util::path_str(p)]);
    } else {
        if cfg!(windows) {
            for v in ["-3.12", "-3.13", "-3.11", "-3.10", "-3"] {
                cands.push(vec!["py".into(), v.into()]);
            }
        }
        cands.push(vec!["python3".into()]);
        cands.push(vec!["python".into()]);
        // Installed without "Add to PATH" (or PATH not refreshed since the install).
        for p in python_install_dirs() {
            cands.push(vec![util::path_str(&p)]);
        }
    }
    let mut seen_old = None;
    for c in cands {
        let py = Py { prog: c };
        if let Some(v) = py.version() {
            if v >= min {
                return Ok((py, v));
            }
            seen_old = Some(v);
        }
    }
    match (explicit, seen_old) {
        (Some(p), _) => bail!("{} is not a working Python {}.{}+", p.display(), min.0, min.1),
        (None, Some(v)) => bail!(
            "found Python {}.{}, but {}.{} or newer is needed. Install it from https://www.python.org/downloads/ \
             (tick \"Add python.exe to PATH\"), or pass --python <path>.",
            v.0, v.1, min.0, min.1
        ),
        (None, None) => bail!(
            "Python {}.{}+ was not found. Install it from https://www.python.org/downloads/ \
             (tick \"Add python.exe to PATH\"), or pass --python <path>.",
            min.0, min.1
        ),
    }
}

/// python.exe / py.exe in the standard python.org install locations, newest first.
pub fn python_install_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !cfg!(windows) {
        return out;
    }
    let mut roots = Vec::new();
    if let Ok(l) = std::env::var("LOCALAPPDATA") {
        roots.push(Path::new(&l).join("Programs").join("Python"));
    }
    for v in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
        if let Ok(p) = std::env::var(v) {
            roots.push(PathBuf::from(p));
        }
    }
    roots.push(PathBuf::from(r"C:\"));
    let mut found: Vec<(u32, PathBuf)> = Vec::new();
    for r in roots {
        let Ok(rd) = fs::read_dir(&r) else { continue };
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_ascii_lowercase();
            if let Some(v) = n
                .strip_prefix("python3")
                .and_then(|x| x.split(['-', '.', '_']).next())
                .and_then(|x| x.parse::<u32>().ok())
            {
                let exe = e.path().join("python.exe");
                if exe.is_file() {
                    found.push((v, exe));
                }
            }
        }
    }
    found.sort_by(|a, b| b.0.cmp(&a.0));
    out.extend(found.into_iter().map(|x| x.1));
    out
}

/// Create (once) `<dir>` as a venv and install the port's Python requirements into it.
pub fn prepare_venv(
    base: &Py,
    dir: &Path,
    requirements: &[PathBuf],
    packages: &[String],
) -> Result<PathBuf> {
    let vpy = if cfg!(windows) {
        dir.join("Scripts").join("python.exe")
    } else {
        dir.join("bin").join("python")
    };
    if !vpy.exists() {
        util::info(&format!(
            "Creating a private Python environment in {}",
            dir.display()
        ));
        util::run(base.cmd().args(["-m", "venv"]).arg(dir))?;
    }
    // Re-install only when the requirement set changes.
    let mut key = String::new();
    for r in requirements {
        key.push_str(&fs::read_to_string(r).unwrap_or_default());
    }
    key.push_str(&packages.join(" "));
    let key = crate::hash::sha256_hex(key.as_bytes());
    let stamp = dir.join(".installer-deps");
    if fs::read_to_string(&stamp)
        .map(|s| s.trim() == key)
        .unwrap_or(false)
    {
        return Ok(vpy);
    }
    if requirements.is_empty() && packages.is_empty() {
        fs::write(&stamp, key)?;
        return Ok(vpy);
    }
    util::info("Installing Python packages (needs internet the first time) ...");
    let mut cmd = Command::new(&vpy);
    cmd.args(["-m", "pip", "install", "--disable-pip-version-check"]);
    for r in requirements {
        cmd.arg("-r").arg(r);
    }
    cmd.args(packages);
    util::run(&mut cmd)?;
    fs::write(&stamp, key)?;
    Ok(vpy)
}

// ---------------------------------------------------------------------------------------------
// uv (managed local Python -- no system Python installation required)
// ---------------------------------------------------------------------------------------------

/// Where the installer caches an automatically downloaded standalone `uv` binary.
pub fn uv_cache_path(root: &Path) -> PathBuf {
    root.join(".installer")
        .join("bin")
        .join(if cfg!(windows) { "uv.exe" } else { "uv" })
}

/// Read `uv --version` (returns `None` if the binary cannot run).
pub fn uv_version(uv: &Path) -> Option<String> {
    let mut c = Command::new(uv);
    c.arg("--version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    let out = util::capture(&mut c)?;
    let line = out.lines().next()?.trim();
    if line.is_empty() {
        None
    } else {
        Some(line.to_string())
    }
}

/// Locate an existing `uv` executable (checkout cache, PATH, or common install folders).
pub fn find_uv(root: Option<&Path>) -> Option<PathBuf> {
    let mut cands: Vec<PathBuf> = Vec::new();
    if let Some(r) = root {
        cands.push(uv_cache_path(r));
    }
    if let Some(p) = util::find_in_path("uv", None) {
        cands.push(p);
    }
    if cfg!(windows) {
        if let Ok(l) = std::env::var("LOCALAPPDATA") {
            cands.push(
                Path::new(&l)
                    .join("Microsoft")
                    .join("WinGet")
                    .join("Links")
                    .join("uv.exe"),
            );
        }
        if let Ok(h) = std::env::var("USERPROFILE") {
            let h = Path::new(&h);
            cands.push(h.join(".local").join("bin").join("uv.exe"));
            cands.push(h.join(".cargo").join("bin").join("uv.exe"));
        }
        if let Ok(a) = std::env::var("APPDATA") {
            cands.push(Path::new(&a).join("uv").join("bin").join("uv.exe"));
        }
    } else if let Ok(h) = std::env::var("HOME") {
        let h = Path::new(&h);
        cands.push(h.join(".local").join("bin").join("uv"));
        cands.push(h.join(".cargo").join("bin").join("uv"));
    }
    for p in cands {
        if p.is_file() && uv_version(&p).is_some() {
            return Some(p);
        }
    }
    None
}

/// Parse a `sha256sum`-format file (`<64 hex>  <filename>`).
pub fn parse_sha256_sum(data: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(data).ok()?;
    let tok = s.split_whitespace().next()?.trim().to_ascii_lowercase();
    if tok.len() == 64 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(tok)
    } else {
        None
    }
}

fn uv_asset_name() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Ok("uv-x86_64-pc-windows-msvc.zip"),
        ("windows", "aarch64") => Ok("uv-aarch64-pc-windows-msvc.zip"),
        ("linux", "x86_64") => Ok("uv-x86_64-unknown-linux-gnu.tar.gz"),
        ("linux", "aarch64") => Ok("uv-aarch64-unknown-linux-gnu.tar.gz"),
        ("macos", "aarch64") => Ok("uv-aarch64-apple-darwin.tar.gz"),
        ("macos", "x86_64") => Ok("uv-x86_64-apple-darwin.tar.gz"),
        (os, arch) => bail!("automatic uv download is not configured for {os}/{arch}"),
    }
}

fn curl_prog() -> PathBuf {
    if cfg!(windows) {
        std::env::var("SystemRoot")
            .map(|r| PathBuf::from(r).join("System32").join("curl.exe"))
            .ok()
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("curl.exe"))
    } else {
        PathBuf::from("curl")
    }
}

fn tar_prog() -> PathBuf {
    if cfg!(windows) {
        std::env::var("SystemRoot")
            .map(|r| PathBuf::from(r).join("System32").join("tar.exe"))
            .ok()
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("tar.exe"))
    } else {
        PathBuf::from("tar")
    }
}

fn find_file_recursive(dir: &Path, name: &str) -> Option<PathBuf> {
    let rd = fs::read_dir(dir).ok()?;
    for e in rd.flatten() {
        let p = e.path();
        if p.is_file() && e.file_name().to_string_lossy().eq_ignore_ascii_case(name) {
            return Some(p);
        }
        if p.is_dir() {
            if let Some(found) = find_file_recursive(&p, name) {
                return Some(found);
            }
        }
    }
    None
}

/// Download the latest official standalone `uv` binary into `dest` (`<root>/.installer/bin/uv.exe`).
pub fn download_uv(dest: &Path, log: &dyn Fn(String)) -> Result<PathBuf> {
    if dest.is_file() && uv_version(dest).is_some() {
        return Ok(dest.to_path_buf());
    }
    let asset = uv_asset_name()?;
    let base = "https://github.com/astral-sh/uv/releases/latest/download";
    let url = format!("{base}/{asset}");
    let sha_url = format!("{url}.sha256");

    log(format!("Downloading uv ({asset}) ..."));
    let parent = dest
        .parent()
        .ctx(|| format!("{} has no parent folder", dest.display()))?;
    fs::create_dir_all(parent).ctx(|| format!("creating {}", parent.display()))?;
    let archive = parent.join(format!("{asset}.part"));
    let stage = parent.join("uv.staging");
    let _ = fs::remove_file(&archive);
    let _ = fs::remove_dir_all(&stage);

    let run_curl = |args: &[&str], out_file: Option<&Path>| -> Result<Vec<u8>> {
        let mut c = Command::new(curl_prog());
        c.args([
            "-fsSL",
            "--retry",
            "3",
            "--retry-delay",
            "2",
            "--connect-timeout",
            "20",
            "-A",
            "infamous-installer",
        ])
        .args(args);
        if let Some(p) = out_file {
            c.arg("-o").arg(p);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000);
        }
        let out = c
            .stdin(Stdio::null())
            .stdout(if out_file.is_some() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stderr(Stdio::piped())
            .output()
            .ctx(|| "could not run curl (it is part of Windows 10 and 11)")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            bail!(
                "uv download failed: {}",
                if err.is_empty() { "no response" } else { &err }
            );
        }
        Ok(out.stdout)
    };

    let expected_sha = run_curl(&[&sha_url], None)
        .ok()
        .and_then(|b| parse_sha256_sum(&b));
    run_curl(&[&url], Some(&archive))?;
    if let Some(expected) = expected_sha {
        let got = crate::hash::sha256_file(&archive)?;
        if got != expected {
            let _ = fs::remove_file(&archive);
            bail!("uv download checksum mismatch (expected {expected}, got {got})");
        }
    }

    fs::create_dir_all(&stage).ctx(|| format!("creating {}", stage.display()))?;
    let mut tar = Command::new(tar_prog());
    tar.arg(if asset.ends_with(".zip") {
        "-xf"
    } else {
        "-xzf"
    })
    .arg(&archive)
    .arg("-C")
    .arg(&stage)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        tar.creation_flags(0x0800_0000);
    }
    let out = tar.output().ctx(|| "could not run tar to unpack uv")?;
    let _ = fs::remove_file(&archive);
    if !out.status.success() {
        let _ = fs::remove_dir_all(&stage);
        bail!(
            "unpacking uv failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let bin_name = if cfg!(windows) { "uv.exe" } else { "uv" };
    let found = find_file_recursive(&stage, bin_name).ctx(|| {
        let _ = fs::remove_dir_all(&stage);
        format!("unpacked uv archive did not contain {bin_name}")
    })?;
    util::copy_file(&found, dest)?;
    let _ = fs::remove_dir_all(&stage);

    if uv_version(dest).is_none() {
        bail!("downloaded {} is not runnable", dest.display());
    }
    log(format!("uv ready at {}", dest.display()));
    Ok(dest.to_path_buf())
}

/// Find an installed `uv` or download standalone `uv` into `<root>/.installer/bin/`.
pub fn ensure_uv(root: &Path, log: &dyn Fn(String)) -> Result<PathBuf> {
    if let Some(p) = find_uv(Some(root)) {
        return Ok(p);
    }
    download_uv(&uv_cache_path(root), log)
}

/// Create (once) a completely local Python + venv via `uv`, ignoring any system Python.
/// The managed CPython lives in `python_dir` (`.installer/python`) and the venv in `venv_dir`
/// (`.installer/venv`). Packages are installed from prebuilt binary wheels (`--only-binary :all:`).
pub fn prepare_venv_uv(
    uv: &Path,
    python_version: &str,
    python_dir: &Path,
    venv_dir: &Path,
    requirements: &[PathBuf],
    packages: &[String],
) -> Result<PathBuf> {
    let vpy = if cfg!(windows) {
        venv_dir.join("Scripts").join("python.exe")
    } else {
        venv_dir.join("bin").join("python")
    };

    let mut key = format!("uv\npython={python_version}\n");
    for r in requirements {
        key.push_str(&fs::read_to_string(r).unwrap_or_default());
        key.push('\n');
    }
    key.push_str(&packages.join(" "));
    let key = crate::hash::sha256_hex(key.as_bytes());
    let stamp = venv_dir.join(".installer-deps");

    if vpy.is_file()
        && fs::read_to_string(&stamp)
            .map(|s| s.trim() == key)
            .unwrap_or(false)
        && util::capture(Command::new(&vpy).arg("--version")).is_some()
    {
        return Ok(vpy);
    }

    fs::create_dir_all(python_dir).ctx(|| format!("creating {}", python_dir.display()))?;
    util::info(&format!(
        "Creating a local Python {python_version} environment via uv in {} ...",
        venv_dir.display()
    ));
    let mut venv_cmd = Command::new(uv);
    venv_cmd
        .args([
            "venv",
            "--python",
            python_version,
            "--python-preference",
            "only-managed",
            "--clear",
        ])
        .arg(venv_dir)
        .env("UV_PYTHON_INSTALL_DIR", python_dir)
        .env("UV_NO_PROGRESS", "1");
    util::run(&mut venv_cmd)?;

    if !requirements.is_empty() || !packages.is_empty() {
        util::info("Installing Python packages via uv (prebuilt wheels) ...");
        let mut pip_cmd = Command::new(uv);
        pip_cmd
            .args(["pip", "install", "--python"])
            .arg(&vpy)
            .args(["--only-binary", ":all:"])
            .env("UV_PYTHON_INSTALL_DIR", python_dir)
            .env("UV_NO_PROGRESS", "1");
        for r in requirements {
            pip_cmd.arg("-r").arg(r);
        }
        pip_cmd.args(packages);
        util::run(&mut pip_cmd)?;
    }

    fs::write(&stamp, key)?;
    Ok(vpy)
}

// ---------------------------------------------------------------------------------------------
// Compiler environment
// ---------------------------------------------------------------------------------------------

pub struct BuildEnv {
    /// Variables to set on every build command (Visual Studio's developer environment).
    pub env: Vec<(String, String)>,
    pub cmake: PathBuf,
    pub ninja: PathBuf,
    pub cc: PathBuf,
    pub cxx: PathBuf,
    pub vs_path: Option<PathBuf>,
}

#[cfg(windows)]
fn env_path(env: &[(String, String)]) -> Option<String> {
    env.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| v.clone())
}

#[cfg(windows)]
fn vs_installation() -> Option<PathBuf> {
    let pf =
        std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into());
    let vswhere = Path::new(&pf).join(r"Microsoft Visual Studio\Installer\vswhere.exe");
    if !vswhere.is_file() {
        return None;
    }
    let base = [
        "-latest",
        "-products",
        "*",
        "-property",
        "installationPath",
        "-requires",
        "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
    ];
    // Prefer an installation that also has "C++ Clang tools for Windows".
    for extra in [Some("Microsoft.VisualStudio.Component.VC.Llvm.Clang"), None] {
        let mut c = Command::new(&vswhere);
        c.args(base);
        if let Some(e) = extra {
            c.arg(e);
        }
        if let Some(out) = util::capture(&mut c) {
            if let Some(line) = out.lines().map(str::trim).find(|l| !l.is_empty()) {
                return Some(PathBuf::from(line));
            }
        }
    }
    None
}

#[cfg(windows)]
fn vs_dev_env(vs: &Path) -> Result<Vec<(String, String)>> {
    use std::os::windows::process::CommandExt;
    let bat = vs.join(r"Common7\Tools\VsDevCmd.bat");
    if !bat.is_file() {
        bail!("{} is missing", bat.display());
    }
    let mut c = Command::new("cmd");
    c.raw_arg(format!(
        "/s /c \"\"{}\" -arch=x64 -host_arch=x64 >nul 2>&1 && set\"",
        bat.display()
    ));
    let out = util::capture(&mut c).ctx(|| format!("could not run {}", bat.display()))?;
    let env: Vec<(String, String)> = out
        .lines()
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| !k.is_empty())
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    if env_path(&env).is_none() {
        bail!("VsDevCmd.bat produced no environment");
    }
    Ok(env)
}

pub fn detect_build_env() -> Result<BuildEnv> {
    #[cfg(windows)]
    {
        let vs = vs_installation().ctx(|| {
            "Visual Studio 2026 Build Tools (or Visual Studio 2022+) with \"Desktop development with C++\" was not found.\n    \
             Install Build Tools from https://visualstudio.microsoft.com/downloads/ and select the workload\n    \
             \"Desktop development with C++\" plus the component \"C++ Clang Compiler for Windows\"."
        })?;
        let env = vs_dev_env(&vs)?;
        let path = env_path(&env);
        let ide = vs.join(r"Common7\IDE\CommonExtensions\Microsoft\CMake");
        let find = |name: &str, fallback: PathBuf| -> Option<PathBuf> {
            util::find_in_path(name, path.as_deref()).or(if fallback.is_file() {
                Some(fallback)
            } else {
                None
            })
        };
        let cc = find("clang-cl", vs.join(r"VC\Tools\Llvm\x64\bin\clang-cl.exe")).ctx(|| {
            "clang-cl was not found. In the Visual Studio Installer, modify your installation and add\n    \
             \"C++ Clang Compiler for Windows\" (Individual components)."
        })?;
        let cmake = find("cmake", ide.join(r"CMake\bin\cmake.exe"))
            .ctx(|| "CMake was not found (add \"C++ CMake tools for Windows\" in the Visual Studio Installer)")?;
        let ninja = find("ninja", ide.join(r"Ninja\ninja.exe"))
            .ctx(|| "Ninja was not found (add \"C++ CMake tools for Windows\" in the Visual Studio Installer)")?;
        Ok(BuildEnv {
            env,
            cmake,
            ninja,
            cxx: cc.clone(),
            cc,
            vs_path: Some(vs),
        })
    }
    #[cfg(not(windows))]
    {
        let cmake = util::find_in_path("cmake", None).ctx(|| "cmake was not found on PATH")?;
        let ninja = util::find_in_path("ninja", None).ctx(|| "ninja was not found on PATH")?;
        let cc = util::find_in_path("clang", None).ctx(|| "clang was not found on PATH")?;
        let cxx = util::find_in_path("clang++", None).ctx(|| "clang++ was not found on PATH")?;
        Ok(BuildEnv {
            env: Vec::new(),
            cmake,
            ninja,
            cc,
            cxx,
            vs_path: None,
        })
    }
}

/// Run a long build command: full output to `log`, ninja's `[n/m]` progress on one console line,
/// error lines echoed as they happen.
pub fn run_logged(cmd: &mut Command, log: &Path) -> Result<()> {
    let shown = util::show_cmd(cmd);
    util::ensure_parent(log)?;
    let file = Arc::new(Mutex::new(
        fs::File::create(log).ctx(|| format!("creating {}", log.display()))?,
    ));
    writeln!(file.lock().unwrap(), "$ {shown}")?;
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ctx(|| format!("could not start: {shown}"))?;
    let errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut threads = Vec::new();
    for pipe in [
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
    ]
    .into_iter()
    .flatten()
    {
        let file = file.clone();
        let errors = errors.clone();
        threads.push(std::thread::spawn(move || {
            let rd = BufReader::new(pipe);
            for line in rd.split(b'\n').map_while(|l| l.ok()) {
                let line = String::from_utf8_lossy(&line).trim_end().to_string();
                let _ = writeln!(file.lock().unwrap(), "{line}");
                let t = line.trim_start();
                if t.starts_with('[') && t.contains('/') && t.find(']').is_some() {
                    let prog = &t[..=t.find(']').unwrap()];
                    let mut tail: String = t[prog.len()..].trim().chars().take(70).collect();
                    if tail.len() == 70 {
                        tail.push_str("...");
                    }
                    print!("\r    {prog} {tail:<75}");
                    let _ = std::io::stdout().flush();
                } else if t.contains("error:")
                    || t.starts_with("FAILED:")
                    || t.contains("LNK1")
                    || t.contains("fatal error")
                {
                    println!("\n    {t}");
                    errors.lock().unwrap().push(t.to_string());
                }
            }
        }));
    }
    for t in threads {
        let _ = t.join();
    }
    let status = child.wait()?;
    println!();
    if !status.success() {
        let n = errors.lock().unwrap().len();
        let lnk = errors.lock().unwrap().iter().any(|e| e.contains("LNK1104"));
        let mut msg = format!(
            "build failed ({n} error line(s)); full log: {}",
            log.display()
        );
        if lnk {
            msg.push_str("\n    LNK1104 usually means the game is still running -- close it and run the installer again.");
        }
        bail!("{msg}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sha256_sum_lines() {
        let line =
            b"4599e5fcab7f4eb1c1524c2ead0a95f825971b5d32015cdc22477193b4b7e27f  uv-x86_64-pc-windows-msvc.zip\n";
        assert_eq!(
            parse_sha256_sum(line).as_deref(),
            Some("4599e5fcab7f4eb1c1524c2ead0a95f825971b5d32015cdc22477193b4b7e27f")
        );
        assert_eq!(parse_sha256_sum(b"not-a-hash file.zip"), None);
    }
}
