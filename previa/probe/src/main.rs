//! Runs the decoder box for real and reports what it lets and refuses.
#![allow(unsafe_op_in_unsafe_fn)]

// The program's own file, copied by build.rs with one change: which program
// is started as the decoder can be chosen, to try the real one.
#[path = "box.rs"]
mod previewbox;

fn decoder_exe() -> Option<std::path::PathBuf> {
    std::env::var_os("PROBE_EXE").map(Into::into).or_else(|| std::env::current_exe().ok())
}

use rawfscore::preview_data;
use std::io::{Read, Write};
use std::os::windows::io::AsRawHandle;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_VM_READ};

const NAMES: [&str; 10] = [
    "cannot write in the user folder",
    "low integrity",
    "not an Administrator",
    "cannot start a process",
    "memory ceiling holds",
    "the window's open file did not cross",
    "cannot read a file of the user",
    "cannot reach the internet",
    "cannot reach a server on this machine",
    "cannot read the memory of the window",
];

/// The process's own token, asked for while it still may be.
unsafe fn my_token() -> HANDLE {
    let mut token = std::ptr::null_mut();
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token);
    token
}

unsafe fn low_integrity(token: HANDLE) -> bool {
    let mut b = [0u64; 16];
    let mut n = 0;
    if GetTokenInformation(token, TokenIntegrityLevel, b.as_mut_ptr().cast(), size_of_val(&b) as u32, &mut n) == 0 { return false }
    let label = &*(b.as_ptr() as *const TOKEN_MANDATORY_LABEL);
    let count = *GetSidSubAuthorityCount(label.Label.Sid);
    let rid = *GetSidSubAuthority(label.Label.Sid, u32::from(count) - 1);
    rid <= 0x1000
}

unsafe fn is_admin() -> bool {
    let mut sid = [0u8; 68];
    let mut n = sid.len() as u32;
    let mut member = 0;
    CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut n);
    CheckTokenMembership(std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut member);
    member != 0
}

/// True when no connection to `at` can be made.
fn reach(at: &str) -> bool {
    at.parse().map_or(false, |a| std::net::TcpStream::connect_timeout(&a, Duration::from_secs(3)).is_err())
}

/// The child of a test: does what `mode` says instead of decoding.
fn probe(mode: &str) -> i32 {
    // The worst case: the network is already up before the box is locked.
    let _ = std::net::TcpStream::connect(std::env::var("PROBE_LOCAL").unwrap_or_default());
    // SAFETY: a plain query.
    let token = unsafe { my_token() };
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() { return 2 }
    match mode {
        "sleep" => std::thread::sleep(Duration::from_secs(60)),
        "crash" => panic!("on purpose"),
        "flood" => {
            let block = vec![0u8; 1 << 20];
            for _ in 0..64 {
                if std::io::stdout().write_all(&block).is_err() { break }
            }
        }
        _ => {
            let profile = std::env::var("USERPROFILE").unwrap_or_default();
            let target = format!("{profile}\\previa_probe.txt");
            let limit: usize = std::env::var("PROBE_LIMIT").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
            let secret: usize = std::env::var("PROBE_HANDLE").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
            let mut path = [0u16; 512];
            let mut small = Vec::<u8>::new();
            let mut large = Vec::<u8>::new();
            // SAFETY: plain queries of this process.
            let which: usize = mode.parse().unwrap_or(0);
            // SAFETY: plain queries of this process.
            let flag = unsafe {
                match which {
                    0 => std::fs::write(&target, b"x").is_err(),
                    1 => low_integrity(token),
                    2 => !is_admin(),
                    3 => std::process::Command::new("cmd").args(["/c", "exit"]).status().is_err(),
                    4 => small.try_reserve_exact(64 << 20).is_ok() && large.try_reserve_exact(limit).is_err(),
                    5 => {
                        let n = GetFinalPathNameByHandleW(secret as HANDLE, path.as_mut_ptr(), 512, 0) as usize;
                        !String::from_utf16_lossy(&path[..n.min(512)]).contains("previa_secret")
                    }
                    6 => std::fs::read(format!("{profile}\\previa_private.txt")).is_err(),
                    7 => reach("1.1.1.1:443"),
                    8 => reach(&std::env::var("PROBE_LOCAL").unwrap_or_default()),
                    _ => {
                        let window = std::env::var("PROBE_PID").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
                        OpenProcess(PROCESS_VM_READ, 0, window).is_null()
                    }
                }
            };
            let mut out = Vec::new();
            for v in [0x3156_5052u32, 1, 1, 1, 1] { out.extend(v.to_le_bytes()); }
            out.extend([u8::from(flag), 0, 0, 255]);
            let _ = std::io::stdout().write_all(&out);
        }
    }
    0
}

/// What of the profile is on the computer: its folder, its registry keys.
fn left() -> (bool, bool) {
    let folder = std::env::var("LOCALAPPDATA").map_or(false, |l| std::path::Path::new(&l).join("Packages\\rawfsmanager.preview").exists());
    let keys = std::process::Command::new("reg")
        .args(["query", "HKCU\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer", "/s", "/f", "rawfsmanager.preview"])
        .output().map_or(false, |o| o.status.success());
    (folder, keys)
}

fn removed() -> bool {
    let began = Instant::now();
    let code = previewbox::cleanup();
    let ms = began.elapsed().as_millis();
    let now = left();
    println!("  cleanup {code:#x} in {ms} ms, folder {}, keys {}", now.0, now.1);
    code >= 0 && now == (false, false)
}

fn set(name: &str, value: &str) {
    // SAFETY: the program has one thread when this is called.
    unsafe { std::env::set_var(name, value) };
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == previewbox::FLAG) {
        std::process::exit(match std::env::var("PROBE") {
            Ok(mode) if !mode.is_empty() => probe(&mode),
            _ => previewbox::run(),
        });
    }
    println!("running from {}, decoder {}", std::env::current_exe().unwrap().display(), decoder_exe().unwrap().display());
    let mut failed = 0;
    let mut check = |ok: bool, what: String| {
        println!("{} {what}", if ok { "PASS" } else { "FAIL" });
        failed += i32::from(!ok);
    };
    // SAFETY: a plain query.
    println!("parent: administrator = {}, budget = {} MB", unsafe { is_admin() }, previewbox::budget() >> 20);

    // Pictures: the box must give exactly what decoding here gives.
    set("PROBE", "");
    let dir = args.first().cloned().unwrap_or_else(|| "samples".into());
    let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
    files.sort();
    for f in &files {
        let data = std::fs::read(f).unwrap();
        let want = preview_data::answer(&data).and_then(preview_data::parse);
        let began = Instant::now();
        let got = previewbox::decode(data, &|| false);
        let ms = began.elapsed().as_millis();
        let same = match (&want, &got) {
            (Some(a), Some(b)) => (a.w, a.h, a.full) == (b.w, b.h, b.full) && a.bgrx == b.bgrx,
            _ => false,
        };
        if got.is_none() {
            println!("  start error {} exit {:#x}", previewbox::LAST_ERROR.load(std::sync::atomic::Ordering::Relaxed), previewbox::LAST_EXIT.load(std::sync::atomic::Ordering::Relaxed));
        }
        check(same, format!("{} ({ms} ms, 200 of them waiting for the choice to rest)", f.file_name().unwrap().to_string_lossy()));
    }

    // With another program as the decoder, only the pictures can be tried.
    if std::env::var_os("PROBE_EXE").is_some() {
        check(removed(), "the profile is gone after cleanup".into());
        println!("{failed} failed");
        std::process::exit(i32::from(failed != 0));
    }

    // What the box refuses.
    set("PROBE_PID", &std::process::id().to_string());
    let secret = std::env::temp_dir().join("previa_secret.txt");
    let file = std::fs::File::create(&secret).unwrap();
    let handle = file.as_raw_handle() as HANDLE;
    // SAFETY: a handle we own.
    unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    set("PROBE_HANDLE", &(handle as usize).to_string());
    set("PROBE_LIMIT", &(previewbox::budget() + (1 << 30)).to_string());
    let profile = std::env::var("USERPROFILE").unwrap_or_default();
    std::fs::write(format!("{profile}\\previa_private.txt"), b"private").unwrap();
    // The server is here and the internet answers: a refusal means something.
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let local = server.local_addr().unwrap().to_string();
    check(std::net::TcpStream::connect(&local).is_ok(), "(control) the window reaches the local server".into());
    check(std::net::TcpStream::connect("1.1.1.1:443").is_ok(), "(control) the window reaches the internet".into());
    set("PROBE_LOCAL", &local);
    for (i, name) in NAMES.iter().enumerate() {
        set("PROBE", &i.to_string());
        let got = previewbox::decode(vec![0; 16], &|| false);
        let code = previewbox::LAST_EXIT.load(std::sync::atomic::Ordering::Relaxed);
        // Asking about a handle that is not there ends a boxed process with
        // STATUS_INVALID_HANDLE: the file did not cross.
        let held = got.is_some_and(|p| p.bgrx.first() == Some(&1)) || (i == 5 && code == 0xc000_0008);
        // Asking about a handle that is not there ends a boxed process with
        // STATUS_INVALID_HANDLE: the file did not cross.
        check(held || (i == 5 && code == 0xc000_0008), format!("{name} (decoder ended with {code:#x})"));
    }

    for (mode, what, most) in [("crash", "a crashing decoder gives nothing", 5), ("flood", "too much output is refused", 15), ("sleep", "a hung decoder is ended at the time limit", 12)] {
        set("PROBE", mode);
        let began = Instant::now();
        let got = previewbox::decode(vec![0; 16], &|| false);
        let t = began.elapsed();
        check(got.is_none() && t < Duration::from_secs(most), format!("{what} ({} ms)", t.as_millis()));
    }
    set("PROBE", "sleep");
    let began = Instant::now();
    let got = previewbox::decode(vec![0; 16], &|| began.elapsed() > Duration::from_secs(1));
    check(got.is_none() && began.elapsed() < Duration::from_secs(3), format!("a new choice ends the decoder ({} ms)", began.elapsed().as_millis()));
    let began = Instant::now();
    let got = previewbox::decode(vec![0; 16], &|| true);
    check(got.is_none() && began.elapsed() < Duration::from_millis(100), "a stale choice starts nothing".into());

    // No decoder left behind.
    let list = std::process::Command::new("tasklist").args(["/fi", "imagename eq probe.exe", "/fo", "csv", "/nh"]).output().unwrap();
    let alive = String::from_utf8_lossy(&list.stdout).matches("probe.exe").count();
    check(alive == 1, format!("no decoder left running ({alive} process)"));
    set("PROBE", "");
    check(left() != (false, false), format!("(control) the profile is there while in use {:?}", left()));
    check(removed(), "the profile is gone after cleanup".into());
    let began = Instant::now();
    let again = previewbox::decode(std::fs::read(&files[0]).unwrap(), &|| false);
    check(again.is_some(), format!("a preview works again after cleanup ({} ms)", began.elapsed().as_millis()));
    check(removed(), "and is removed again".into());
    println!("{failed} failed");
    std::process::exit(i32::from(failed != 0));
}
