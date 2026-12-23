//! The user's game files: locating the dump, reading PARAM.SFO, getting a decrypted EBOOT.elf,
//! and the byte-level extractions the pipeline needs.

use crate::bail;
use crate::hash;
use crate::update;
use crate::util::{self, Ctx, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub struct Game {
    /// Folder that holds PS3_GAME (and usually PS3_DISC.SFB).
    pub root: PathBuf,
    pub usrdir: PathBuf,
    pub sfo: BTreeMap<String, String>,
}

impl Game {
    pub fn title_id(&self) -> &str {
        self.sfo.get("TITLE_ID").map(|s| s.as_str()).unwrap_or("?")
    }
    pub fn title(&self) -> &str {
        self.sfo.get("TITLE").map(|s| s.as_str()).unwrap_or("?")
    }
    pub fn eboot_bin(&self) -> PathBuf {
        self.usrdir.join("EBOOT.BIN")
    }
    pub fn eboot_elf(&self) -> PathBuf {
        self.usrdir.join("EBOOT.elf")
    }
}

/// Accepts the disc folder, its PS3_GAME or USRDIR folder, or the EBOOT file itself.
pub fn locate(input: &Path) -> Result<Game> {
    let input = util::absolute(input);
    let mut cands: Vec<PathBuf> = Vec::new();
    let mut p: Option<&Path> = Some(&input);
    for _ in 0..4 {
        let Some(d) = p else { break };
        cands.push(d.to_path_buf());
        p = d.parent();
    }
    for c in &cands {
        let sfo = c.join("PS3_GAME").join("PARAM.SFO");
        if sfo.is_file() {
            let usrdir = c.join("PS3_GAME").join("USRDIR");
            if !usrdir.is_dir() {
                bail!("{} has no PS3_GAME\\USRDIR folder", c.display());
            }
            let sfo = read_sfo(&sfo)?;
            return Ok(Game {
                root: c.clone(),
                usrdir,
                sfo,
            });
        }
    }
    bail!(
        "could not find PS3_GAME\\PARAM.SFO in or above {}.\n    Point the installer at the folder of your game dump \
         (the one that contains PS3_GAME).",
        input.display()
    )
}

pub fn read_sfo(path: &Path) -> Result<BTreeMap<String, String>> {
    let d = fs::read(path).ctx(|| format!("reading {}", path.display()))?;
    parse_sfo(&d).ctx(|| format!("{} is not a valid PARAM.SFO", path.display()))
}

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?))
}
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?))
}
fn u32be(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(o..o + 4)?.try_into().ok()?))
}
fn u16be(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(d.get(o..o + 2)?.try_into().ok()?))
}

pub fn parse_sfo(d: &[u8]) -> Option<BTreeMap<String, String>> {
    if d.get(0..4)? != b"\0PSF" {
        return None;
    }
    let key_tab = u32le(d, 8)? as usize;
    let data_tab = u32le(d, 12)? as usize;
    let n = u32le(d, 16)? as usize;
    let mut out = BTreeMap::new();
    for i in 0..n.min(1024) {
        let e = 20 + i * 16;
        let key_off = u16le(d, e)? as usize;
        let fmt = u16le(d, e + 2)?;
        let len = u32le(d, e + 4)? as usize;
        let data_off = u32le(d, e + 12)? as usize;
        let ks = key_tab + key_off;
        let kend = ks + d.get(ks..)?.iter().position(|&b| b == 0)?;
        let key = String::from_utf8_lossy(&d[ks..kend]).into_owned();
        let v = d.get(data_tab + data_off..data_tab + data_off + len)?;
        let val = match fmt {
            0x0404 => u32le(v, 0).map(|x| x.to_string()).unwrap_or_default(),
            _ => String::from_utf8_lossy(v)
                .trim_end_matches('\0')
                .to_string(),
        };
        out.insert(key, val);
    }
    Some(out)
}

#[derive(Debug, PartialEq)]
pub enum Kind {
    /// Plain 64-bit big-endian PowerPC ELF: what the pipeline wants.
    Elf,
    /// Retail SELF: encrypted, needs RPCS3 (or another decrypter) first.
    RetailSelf,
    /// Debug/"fake" SELF: unwrappable without keys (ps3recomp/tools/unfself.py).
    DebugSelf,
    Unknown,
}

pub fn classify(path: &Path) -> Result<Kind> {
    let mut f = fs::File::open(path).ctx(|| format!("opening {}", path.display()))?;
    let mut h = [0u8; 0x40];
    use std::io::Read;
    let n = f.read(&mut h)?;
    let h = &h[..n];
    if h.starts_with(b"\x7fELF") {
        // ELFCLASS64, big-endian, e_machine 21 (PPC64)
        if h.len() >= 0x14 && h[4] == 2 && h[5] == 2 && u16be(h, 0x12) == Some(21) {
            return Ok(Kind::Elf);
        }
        return Ok(Kind::Unknown);
    }
    if h.starts_with(b"SCE\0") {
        return Ok(if u16be(h, 8) == Some(0x8000) {
            Kind::DebugSelf
        } else {
            Kind::RetailSelf
        });
    }
    Ok(Kind::Unknown)
}

/// RPCS3's command line decrypter writes EBOOT.elf next to EBOOT.BIN.
/// Runs headlessly (`--no-gui --allow-any-location`) so a portable download inside `.installer/`
/// never pops up a GUI window or rejects its folder path.
pub fn decrypt_with_rpcs3(rpcs3: &Path, bin: &Path) -> Result<()> {
    util::info(&format!("Running RPCS3 to decrypt {} ...", bin.display()));
    if let Some(d) = rpcs3.parent() {
        let _ = fs::create_dir_all(d.join("log"));
    }
    let run_once = |args: &[&str]| -> Result<()> {
        let mut cmd = Command::new(rpcs3);
        cmd.args(args).arg(bin);
        if let Some(d) = rpcs3.parent() {
            cmd.current_dir(d);
        }
        util::run(&mut cmd)
    };
    let elf = bin.with_file_name("EBOOT.elf");
    if run_once(&["--no-gui", "--allow-any-location", "--decrypt"]).is_ok() && elf.is_file() {
        return Ok(());
    }
    // Fallback for older RPCS3 builds that do not understand `--allow-any-location`.
    run_once(&["--decrypt"])
}

pub fn manual_decrypt_help(bin: &Path) -> String {
    format!(
        "Your EBOOT.BIN is encrypted (a retail SELF). The installer needs the decrypted EBOOT.elf.\n\
         \n\
         The installer normally downloads RPCS3 automatically; if you are offline, pass\n    \
         --rpcs3 \"C:\\path\\to\\rpcs3.exe\"\n\
         Or decrypt by hand in RPCS3:  Utilities -> Decrypt PS3 Binaries -> pick\n    {}\n\
         RPCS3 writes EBOOT.elf next to it; then run the installer again.",
        bin.display()
    )
}

/// Where the installer caches an automatically downloaded portable RPCS3.
pub fn rpcs3_cache_dir(root: &Path) -> PathBuf {
    root.join(".installer").join("tools").join("rpcs3")
}

/// rpcs3.exe in the usual user/system folders.
pub fn find_rpcs3() -> Option<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for v in ["ProgramFiles", "ProgramW6432", "LOCALAPPDATA", "APPDATA"] {
        if let Ok(p) = std::env::var(v) {
            roots.push(PathBuf::from(p));
        }
    }
    if let Ok(h) = std::env::var("USERPROFILE") {
        let h = PathBuf::from(h);
        for s in [
            "Desktop",
            "Downloads",
            "Documents",
            "Games",
            "Emulators",
            "OneDrive\\Desktop",
            "OneDrive\\Documents",
        ] {
            roots.push(h.join(s));
        }
        roots.push(h);
    }
    for d in [
        "C:\\",
        "D:\\",
        "E:\\",
        "C:\\Games",
        "D:\\Games",
        "C:\\Emulators",
        "D:\\Emulators",
    ] {
        roots.push(PathBuf::from(d));
    }
    for r in roots {
        let direct = r.join("rpcs3.exe");
        if direct.is_file() {
            return Some(direct);
        }
        let Ok(rd) = fs::read_dir(&r) else {
            continue;
        };
        for e in rd.flatten() {
            if e.file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains("rpcs3")
            {
                let p = e.path().join("rpcs3.exe");
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Find an already-available RPCS3 binary without downloading anything.
pub fn find_existing_rpcs3(root: &Path, explicit: Option<&Path>) -> Result<Option<PathBuf>> {
    if let Some(p) = explicit {
        if !p.is_file() {
            bail!("--rpcs3 does not exist: {}", p.display());
        }
        return Ok(Some(p.to_path_buf()));
    }
    for cand in [
        rpcs3_cache_dir(root).join("rpcs3.exe"),
        root.join("tools").join("rpcs3").join("rpcs3.exe"),
    ] {
        if cand.is_file() {
            return Ok(Some(cand));
        }
    }
    Ok(find_rpcs3())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rpcs3Release {
    pub version: String,
    pub url: String,
    pub sha256: Option<String>,
}

/// Parse `https://update.rpcs3.net/?api=v2&c=00000000&os_type=windows&os_arch=x64`.
pub fn parse_rpcs3_update_api(data: &[u8]) -> Result<Rpcs3Release> {
    let j = update::parse_json(data)?;
    let latest = j
        .get("latest_build")
        .ctx(|| "RPCS3 update API response has no latest_build")?;
    let win = latest
        .get("windows")
        .ctx(|| "RPCS3 update API response has no windows build")?;
    let url = win
        .get("download")
        .and_then(|v| v.str())
        .filter(|s| !s.is_empty())
        .ctx(|| "RPCS3 update API response has no windows download URL")?
        .to_string();
    let version = latest
        .get("version")
        .and_then(|v| v.str())
        .unwrap_or("latest")
        .to_string();
    let sha256 = win
        .get("checksum")
        .and_then(|v| v.str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    Ok(Rpcs3Release {
        version,
        url,
        sha256,
    })
}

/// Parse `https://api.github.com/repos/RPCS3/rpcs3-binaries-win/releases/latest`.
pub fn parse_rpcs3_github_release(data: &[u8]) -> Result<Rpcs3Release> {
    let j = update::parse_json(data)?;
    let version = j
        .get("tag_name")
        .or_else(|| j.get("name"))
        .and_then(|v| v.str())
        .unwrap_or("latest")
        .to_string();
    let assets = match j.get("assets") {
        Some(update::Json::Arr(v)) => v,
        _ => bail!("RPCS3 GitHub release has no assets array"),
    };
    let mut fallback_url: Option<String> = None;
    for a in assets {
        let Some(name) = a.get("name").and_then(|v| v.str()) else {
            continue;
        };
        let Some(url) = a.get("browser_download_url").and_then(|v| v.str()) else {
            continue;
        };
        let low = name.to_ascii_lowercase();
        if low.ends_with("_win64_msvc.7z") {
            return Ok(Rpcs3Release {
                version,
                url: url.to_string(),
                sha256: None,
            });
        }
        if low.ends_with(".7z") && fallback_url.is_none() {
            fallback_url = Some(url.to_string());
        }
    }
    let url = fallback_url.ctx(|| "RPCS3 GitHub release has no .7z asset")?;
    Ok(Rpcs3Release {
        version,
        url,
        sha256: None,
    })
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

fn curl_base(url: &str, accept: Option<&str>, github_auth: bool) -> Command {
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
    ]);
    if let Some(a) = accept {
        c.arg("-H").arg(format!("Accept: {a}"));
    }
    if github_auth {
        if let Ok(tok) = std::env::var("GITHUB_TOKEN") {
            if !tok.trim().is_empty() {
                c.arg("-H")
                    .arg(format!("Authorization: Bearer {}", tok.trim()));
            }
        }
    }
    c.arg(url);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    c.stdin(Stdio::null());
    c
}

fn fetch_url_bytes(url: &str, accept: Option<&str>, github_auth: bool) -> Result<Vec<u8>> {
    let out = curl_base(url, accept, github_auth)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ctx(|| "could not run curl (it is part of Windows 10 and 11)")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!(
            "request to {url} failed: {}",
            if err.is_empty() { "no response" } else { &err }
        );
    }
    Ok(out.stdout)
}

fn download_url_file(url: &str, dest: &Path) -> Result<()> {
    util::ensure_parent(dest)?;
    let out = curl_base(url, None, false)
        .arg("-o")
        .arg(dest)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .ctx(|| "could not run curl (it is part of Windows 10 and 11)")?;
    if !out.status.success() {
        let _ = fs::remove_file(dest);
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!(
            "download failed ({url}): {}",
            if err.is_empty() { "no response" } else { &err }
        );
    }
    Ok(())
}

/// Query the official RPCS3 update service first (includes SHA-256 and avoids GitHub API rate
/// limits), falling back to `RPCS3/rpcs3-binaries-win` GitHub Releases.
pub fn fetch_latest_rpcs3_release() -> Result<Rpcs3Release> {
    let update_url = "https://update.rpcs3.net/?api=v2&c=00000000&os_type=windows&os_arch=x64";
    match fetch_url_bytes(update_url, None, false).and_then(|b| parse_rpcs3_update_api(&b)) {
        Ok(rel) => Ok(rel),
        Err(first_err) => {
            let gh_url = "https://api.github.com/repos/RPCS3/rpcs3-binaries-win/releases/latest";
            fetch_url_bytes(gh_url, Some("application/vnd.github+json"), true)
                .and_then(|b| parse_rpcs3_github_release(&b))
                .map_err(|gh_err| {
                    util::Error(format!(
                        "could not look up the latest RPCS3 release ({first_err}; GitHub fallback: {gh_err})"
                    ))
                })
        }
    }
}

fn extract_7z(archive: &Path, dest: &Path) -> Result<()> {
    fs::create_dir_all(dest).ctx(|| format!("creating {}", dest.display()))?;
    let tar = if cfg!(windows) {
        std::env::var("SystemRoot")
            .map(|s| PathBuf::from(s).join("System32").join("tar.exe"))
            .ok()
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("tar.exe"))
    } else {
        PathBuf::from("tar")
    };
    let mut cmd = Command::new(&tar);
    cmd.arg("-xf")
        .arg(archive)
        .arg("-C")
        .arg(dest)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let tar_err = match cmd.output() {
        Ok(out) if out.status.success() => return Ok(()),
        Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_string(),
        Err(e) => e.to_string(),
    };

    // Fallback: 7-Zip if Windows' bundled bsdtar is too old to support .7z.
    let mut seven_z = util::find_in_path("7z", None);
    if seven_z.is_none() && cfg!(windows) {
        let p = PathBuf::from(r"C:\Program Files\7-Zip\7z.exe");
        if p.is_file() {
            seven_z = Some(p);
        }
    }
    if let Some(sz) = seven_z {
        let mut c = Command::new(sz);
        c.arg("x")
            .arg("-y")
            .arg(format!("-o{}", dest.display()))
            .arg(archive)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000);
        }
        if let Ok(out) = c.output() {
            if out.status.success() {
                return Ok(());
            }
        }
    }
    bail!("unpacking RPCS3 archive failed ({tar_err})")
}

/// Download and unpack the latest portable Windows RPCS3 build into `dest_dir`.
pub fn download_rpcs3(dest_dir: &Path, log: &dyn Fn(String)) -> Result<PathBuf> {
    if !cfg!(windows) {
        bail!("automatic RPCS3 download is only supported on Windows; pass --rpcs3 <path>");
    }
    let exe = dest_dir.join("rpcs3.exe");
    if exe.is_file() {
        return Ok(exe);
    }
    log("Checking latest RPCS3 Windows release ...".into());
    let rel = fetch_latest_rpcs3_release()?;
    log(format!("Downloading RPCS3 {} ...", rel.version));

    let parent = dest_dir
        .parent()
        .ctx(|| format!("{} has no parent folder", dest_dir.display()))?;
    fs::create_dir_all(parent).ctx(|| format!("creating {}", parent.display()))?;
    let archive = parent.join("rpcs3.7z.part");
    let stage = parent.join("rpcs3.staging");
    let _ = fs::remove_file(&archive);
    let _ = fs::remove_dir_all(&stage);

    download_url_file(&rel.url, &archive)?;
    if let Some(expected) = &rel.sha256 {
        let got = hash::sha256_file(&archive)?;
        if &got != expected {
            let _ = fs::remove_file(&archive);
            bail!("RPCS3 download checksum mismatch (expected {expected}, got {got})");
        }
    }

    log("Unpacking RPCS3 ...".into());
    if let Err(e) = extract_7z(&archive, &stage) {
        let _ = fs::remove_file(&archive);
        let _ = fs::remove_dir_all(&stage);
        return Err(e);
    }
    let _ = fs::remove_file(&archive);
    if !stage.join("rpcs3.exe").is_file() {
        let _ = fs::remove_dir_all(&stage);
        bail!("unpacked RPCS3 archive did not contain rpcs3.exe");
    }
    if dest_dir.exists() {
        fs::remove_dir_all(dest_dir).ctx(|| format!("removing old {}", dest_dir.display()))?;
    }
    fs::rename(&stage, dest_dir).ctx(|| {
        format!(
            "moving unpacked RPCS3 from {} to {}",
            stage.display(),
            dest_dir.display()
        )
    })?;
    log(format!("RPCS3 ready at {}", exe.display()));
    Ok(exe)
}

/// Locate an existing RPCS3 installation or download the latest release into `.installer/tools/rpcs3`.
pub fn ensure_rpcs3(root: &Path, explicit: Option<&Path>, log: &dyn Fn(String)) -> Result<PathBuf> {
    if let Some(found) = find_existing_rpcs3(root, explicit)? {
        return Ok(found);
    }
    download_rpcs3(&rpcs3_cache_dir(root), log)
}

/// WWS job modules embedded in the PPU ELF. Layout (big-endian words):
///   +0x00 four `ila` instructions | +0x10 entry offset | +0x14 image size | +0x18 | +0x1C | +0x20 0xC0DEC0DE
/// Saved as jobmod_<sha1[:12]>_e<entry, %04X>.bin, which is how the port has always named them.
pub fn extract_jobmods(elf: &Path, out_dir: &Path) -> Result<Vec<String>> {
    let d = fs::read(elf).ctx(|| format!("reading {}", elf.display()))?;
    fs::create_dir_all(out_dir).ctx(|| format!("creating {}", out_dir.display()))?;
    let mut names = Vec::new();
    let magic = [0xC0, 0xDE, 0xC0, 0xDE];
    let mut i = 0x20;
    while i + 4 <= d.len() {
        if d[i..i + 4] == magic && (i - 0x20) % 4 == 0 {
            let start = i - 0x20;
            let entry = u32be(&d, start + 0x10).unwrap_or(0);
            let size = u32be(&d, start + 0x14).unwrap_or(0) as usize;
            // Sanity: the module begins with four `ila` (opcode 0b0100001) and fits in local store.
            let ila = (0..4).all(|k| {
                u32be(&d, start + 4 * k)
                    .map(|w| w >> 25 == 0x21)
                    .unwrap_or(false)
            });
            if ila
                && (0x24..=0x40000).contains(&size)
                && start + size <= d.len()
                && (entry as usize) < size
            {
                let m = &d[start..start + size];
                let name = format!("jobmod_{}_e{:04X}", &hash::hex(&hash::sha1(m))[..12], entry);
                let path = out_dir.join(format!("{name}.bin"));
                if !names.contains(&name) {
                    fs::write(&path, m).ctx(|| format!("writing {}", path.display()))?;
                    names.push(name);
                }
                i = start + size.max(0x24);
                continue;
            }
        }
        i += 4;
    }
    if names.is_empty() {
        bail!("no WWS job modules (C0DEC0DE) found in {}", elf.display());
    }
    Ok(names)
}

/// Copy `len` bytes at `offset` of `src` into `dst`.
pub fn carve(src: &Path, offset: u64, len: u64, dst: &Path) -> Result<()> {
    let d = fs::read(src).ctx(|| format!("reading {}", src.display()))?;
    let (o, l) = (offset as usize, len as usize);
    if o.checked_add(l).map(|e| e > d.len()).unwrap_or(true) {
        bail!(
            "carve {:#x}+{:#x} is past the end of {} ({} bytes)",
            offset,
            len,
            src.display(),
            d.len()
        );
    }
    util::write_file(dst, &d[o..o + l])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sfo_roundtrip() {
        // Build a 2-entry SFO by hand.
        let keys = b"TITLE\0TITLE_ID\0\0";
        let title = b"inFamous\0\0\0\0";
        let tid = b"BCES00220\0\0\0\0\0\0\0";
        let n = 2u32;
        let key_tab = 20 + 16 * n;
        let data_tab = key_tab + keys.len() as u32;
        let mut d = Vec::new();
        d.extend_from_slice(b"\0PSF");
        d.extend_from_slice(&0x0101u32.to_le_bytes());
        d.extend_from_slice(&key_tab.to_le_bytes());
        d.extend_from_slice(&data_tab.to_le_bytes());
        d.extend_from_slice(&n.to_le_bytes());
        for (ko, len, max, off) in [(0u16, 9u32, 12u32, 0u32), (6, 10, 16, 12)] {
            d.extend_from_slice(&ko.to_le_bytes());
            d.extend_from_slice(&0x0204u16.to_le_bytes());
            d.extend_from_slice(&len.to_le_bytes());
            d.extend_from_slice(&max.to_le_bytes());
            d.extend_from_slice(&off.to_le_bytes());
        }
        d.extend_from_slice(keys);
        d.extend_from_slice(title);
        d.extend_from_slice(tid);
        let m = parse_sfo(&d).unwrap();
        assert_eq!(m["TITLE"], "inFamous");
        assert_eq!(m["TITLE_ID"], "BCES00220");
    }

    #[test]
    fn parse_rpcs3_update_api_json() {
        let sample = br#"{
            "return_code": -1,
            "latest_build": {
                "version": "0.0.44-20783",
                "windows": {
                    "download": "https:\/\/github.com\/RPCS3\/rpcs3-binaries-win\/releases\/download\/build-abc\/rpcs3-v0.0.44-20783-abc_win64_msvc.7z",
                    "size": 36659823,
                    "checksum": "86704603AD1889DA591BED5CFA05B57631681E931DB2B3482F176E7BE6FDE79D"
                }
            }
        }"#;
        let rel = parse_rpcs3_update_api(sample).unwrap();
        assert_eq!(rel.version, "0.0.44-20783");
        assert_eq!(
            rel.url,
            "https://github.com/RPCS3/rpcs3-binaries-win/releases/download/build-abc/rpcs3-v0.0.44-20783-abc_win64_msvc.7z"
        );
        assert_eq!(
            rel.sha256.as_deref(),
            Some("86704603ad1889da591bed5cfa05b57631681e931db2b3482f176e7be6fde79d")
        );
    }

    #[test]
    fn parse_rpcs3_github_release_json() {
        let sample = br#"{
            "tag_name": "build-1234",
            "assets": [
                {"name": "rpcs3-v0.0.44_win64_clang.7z", "browser_download_url": "https://example.invalid/clang.7z"},
                {"name": "rpcs3-v0.0.44_win64_msvc.7z", "browser_download_url": "https://example.invalid/msvc.7z"}
            ]
        }"#;
        let rel = parse_rpcs3_github_release(sample).unwrap();
        assert_eq!(rel.version, "build-1234");
        assert_eq!(rel.url, "https://example.invalid/msvc.7z");
        assert_eq!(rel.sha256, None);
    }
}
