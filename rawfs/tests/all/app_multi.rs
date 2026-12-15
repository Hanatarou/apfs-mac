//! The application finds the other devices of a volume that has an external
//! ext4 journal, an external XFS log or several F2FS devices, from the one
//! device it was given (the others lie beside it). Without them the volume
//! would open read-only or not at all, which is what each test checks.

use std::path::PathBuf;
use std::process::Command;

struct Folder(PathBuf);
impl Folder {
    fn new(tag: &str) -> Folder {
        let p = std::env::temp_dir().join(format!("rawfs-appm-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Folder(p)
    }
    fn file(&self, name: &str, mib: u64) -> PathBuf {
        let p = self.0.join(name);
        std::fs::File::create(&p).unwrap().set_len(mib << 20).unwrap();
        p
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(c: &mut Command) -> Option<String> {
    let o = c.output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn open_app(path: &PathBuf, write: bool) -> rawfscore::App {
    let mut app = rawfscore::App::default();
    app.source_path = path.to_string_lossy().into_owned();
    app.write_mode = write;
    app.open_source();
    app
}

#[test]
fn the_app_finds_the_external_journal_of_an_ext4_volume() {
    let d = Folder::new("ext4");
    let (fs, jn) = (d.file("a-fs.img", 48), d.file("b-jn.img", 8));
    let Some(lj) = run(Command::new("losetup").args(["-f", "--show"]).arg(&jn)) else {
        crate::strict::missing("loop devices");
        return;
    };
    let lf = run(Command::new("losetup").args(["-f", "--show"]).arg(&fs));
    let src = d.0.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("hello.txt"), b"journal elsewhere").unwrap();
    let made = lf.as_ref().is_some_and(|lf| {
        run(Command::new("mke2fs").args(["-q", "-F", "-O", "journal_dev", "-b", "4096", &lj])).is_some()
            && run(Command::new("mke2fs").args([
                "-q", "-F", "-t", "ext4", "-b", "4096", "-J", &format!("device={lj}"), "-d",
                src.to_str().unwrap(), lf,
            ]))
            .is_some()
    });
    if let Some(lf) = &lf {
        let _ = Command::new("losetup").args(["-d", lf]).status();
    }
    let _ = Command::new("losetup").args(["-d", &lj]).status();
    if !made {
        crate::strict::missing("mke2fs with an external journal");
        return;
    }
    let app = open_app(&fs, true);
    let t = app.target.as_ref().expect("the volume opened");
    assert_eq!(t.kind(), "ext4");
    assert!(t.writable(), "the journal was found: the volume is writable");
    assert_eq!(app.opened.as_ref().unwrap().members.len(), 1);
    use rawfscore::fs_core::FileSystem;
    assert_eq!(t.read_file_all("/hello.txt", 100).unwrap(), b"journal elsewhere");
}

#[test]
fn the_app_finds_the_external_log_of_an_xfs_volume() {
    let d = Folder::new("xfs");
    let (data, log) = (d.file("a-data.img", 300), d.file("b-log.img", 70));
    let ok = run(Command::new("mkfs.xfs").args(["-q", "-f", "-l"]).arg(format!("logdev={},size=64m", log.display())).arg(&data));
    if ok.is_none() {
        crate::strict::missing("mkfs.xfs");
        return;
    }
    let app = open_app(&data, true);
    let t = app.target.as_ref().expect("the volume opened");
    assert_eq!(t.kind(), "xfs");
    assert!(t.writable(), "the log was found: the volume is writable");
    assert_eq!(app.opened.as_ref().unwrap().members.len(), 2);
}

#[test]
fn the_app_joins_the_devices_of_an_f2fs_volume() {
    let d = Folder::new("f2fs");
    let names = ["d0.img", "d1.img", "d2.img"];
    for n in names {
        d.file(n, 160);
    }
    let ok = Command::new("mkfs.f2fs")
        .args(["-q", "-f", "-c", "d1.img", "-c", "d2.img", "d0.img"])
        .current_dir(&d.0)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        crate::strict::missing("mkfs.f2fs -c");
        return;
    }
    let app = open_app(&d.0.join("d0.img"), true);
    let t = app.target.as_ref().expect("the volume opened over its devices");
    assert_eq!(t.kind(), "f2fs");
    assert!(t.writable());
    assert_eq!(app.opened.as_ref().unwrap().members.len(), 3);
}

#[test]
fn the_app_asks_for_the_realtime_device_of_an_xfs_volume() {
    let d = Folder::new("xfsrt");
    let (data, rt) = (d.file("a-data.img", 300), d.file("b-rt.img", 64));
    let ok = run(Command::new("mkfs.xfs").args(["-q", "-f", "-r"]).arg(format!("rtdev={}", rt.display())).arg(&data));
    if ok.is_none() {
        crate::strict::missing("mkfs.xfs -r");
        return;
    }
    let mut app = open_app(&data, true);
    assert!(app.target.is_some());
    assert!(app.needs_xfs_rt(), "the volume has a realtime section and none was named");
    assert!(!app.target.as_ref().unwrap().writable(), "without it the volume is read-only");
    app.set_xfs_rt(rt.to_str().unwrap());
    assert!(!app.needs_xfs_rt());
    let t = app.target.as_ref().expect("opened with the realtime device");
    assert_eq!(t.kind(), "xfs");
    assert_eq!(app.opened.as_ref().unwrap().members.len(), 2, "rt={:?} needs={}", app.opened.as_ref().unwrap().members, app.needs_xfs_rt());
    assert!(t.writable(), "with the realtime device the volume is writable");
    assert_eq!(app.opened.as_ref().unwrap().members.len(), 2);
    app.close_target();
    assert!(!app.needs_xfs_rt());
}


#[test]
fn the_volume_information_shows_the_mode_the_reason_and_the_devices() {
    let d = Folder::new("xfsrt-info");
    let (data, rt) = (d.file("a-data.img", 300), d.file("b-rt.img", 64));
    let ok = run(Command::new("mkfs.xfs").args(["-q", "-f", "-r"]).arg(format!("rtdev={}", rt.display())).arg(&data));
    if ok.is_none() {
        crate::strict::missing("mkfs.xfs -r");
        return;
    }
    let mut app = open_app(&data, true);
    let v = app.volume_info().expect("a volume is open");
    let row = |app: &rawfscore::app::App, v: &rawfscore::app::VolumeInfoView, k: &str| v.rows.iter().find(|r| r.0 == app.lang.tr(k)).map(|r| r.1.clone());
    assert_eq!(row(&app, &v, "info.system").as_deref(), Some("xfs"));
    assert!(!v.writable, "without the realtime device the volume is read-only");
    assert!(v.reason.is_some(), "the window says why");
    assert!(row(&app, &v, "info.size").is_some() && row(&app, &v, "info.block").is_some());
    app.set_xfs_rt(rt.to_str().unwrap());
    let v = app.volume_info().unwrap();
    assert!(v.writable && v.reason.is_none(), "{:?}", v.reason);
    let devices = row(&app, &v, "info.devices").unwrap();
    assert!(devices.contains("a-data.img") || devices.contains("b-rt.img"), "{devices}");
    // write mode off: read-only because of the switch, not the engine
    app.set_write_mode(false);
    app.open_source();
    let v = app.volume_info().unwrap();
    assert!(!v.writable);
    assert_eq!(v.reason.as_deref(), Some(app.lang.tr("info.write_off").as_str()));
    let text = v.to_text("mode", "features");
    assert!(text.contains("xfs"), "{text}");
    app.close_target();
    assert!(app.volume_info().is_none(), "nothing open, nothing to show");
}

// ---- the same volumes with every device in its own LUKS container --------

const PASS: &str = "correct horse battery";

/// Wraps each (container, plain image) pair in LUKS2 (own master key, one
/// passphrase) with `tools/luks_wrap.sh` and removes the plain images.
fn wrap(pairs: &[(&PathBuf, &PathBuf)]) -> bool {
    let mut c = Command::new("bash");
    c.arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tools/luks_wrap.sh"));
    for (lk, img) in pairs {
        c.arg(lk).arg(img);
    }
    // A log, or the bitmaps of F2FS, are read through zeroed areas: no holes
    // in the containers of those (a hole decrypts to noise).
    c.env("LUKS_WRAP_FULL", if pairs.len() == 3 { "." } else { "log.dat" });
    let ok = c.output().map(|o| o.status.success()).unwrap_or(false);
    for (_, img) in pairs {
        let _ = std::fs::remove_file(img);
    }
    ok
}

fn unlock(path: &PathBuf) -> rawfscore::App {
    let mut app = rawfscore::App::default();
    app.source_path = path.to_string_lossy().into_owned();
    app.write_mode = true;
    app.open_source();
    assert_eq!(app.locked_parts().len(), 1, "the container asks for its passphrase");
    app.unlock_part("luks", PASS).expect("unlock");
    app
}

#[test]
fn the_app_finds_the_ext4_journal_inside_luks_in_a_file_of_another_extension() {
    let d = Folder::new("lext4");
    let (fs, jn) = (d.file("fs.img", 48), d.file("jn.img", 8));
    let Some(lj) = run(Command::new("losetup").args(["-f", "--show"]).arg(&jn)) else {
        crate::strict::missing("loop devices");
        return;
    };
    let lf = run(Command::new("losetup").args(["-f", "--show"]).arg(&fs));
    let src = d.0.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("hello.txt"), b"journal inside luks").unwrap();
    let made = lf.as_ref().is_some_and(|lf| {
        run(Command::new("mke2fs").args(["-q", "-F", "-O", "journal_dev", "-b", "4096", &lj])).is_some()
            && run(Command::new("mke2fs").args([
                "-q", "-F", "-t", "ext4", "-b", "4096", "-J", &format!("device={lj}"), "-d",
                src.to_str().unwrap(), lf,
            ]))
            .is_some()
    });
    if let Some(lf) = &lf {
        let _ = Command::new("losetup").args(["-d", lf]).status();
    }
    let _ = Command::new("losetup").args(["-d", &lj]).status();
    let (cf, cj) = (d.0.join("volume.luks"), d.0.join("the-journal.bin"));
    if !made || !wrap(&[(&cf, &fs), (&cj, &jn)]) {
        crate::strict::missing("mke2fs journal_dev, cryptsetup and python cryptography");
        return;
    }
    let app = unlock(&cf);
    let t = app.target.as_ref().expect("the volume opened");
    assert_eq!(t.kind(), "ext4");
    assert!(t.writable(), "the journal container was found and unlocked");
    assert_eq!(app.opened.as_ref().unwrap().members.len(), 1, "the journal device is a member");
    use rawfscore::fs_core::FileSystem;
    assert_eq!(t.read_file_all("/hello.txt", 100).unwrap(), b"journal inside luks");
}

#[test]
fn the_app_finds_the_xfs_log_inside_luks() {
    let d = Folder::new("lxfs");
    let (data, log) = (d.file("data.img", 300), d.file("log.img", 70));
    let ok = run(Command::new("mkfs.xfs").args(["-q", "-f", "-l"]).arg(format!("logdev={},size=64m", log.display())).arg(&data));
    let (cd, cl) = (d.0.join("data.luks"), d.0.join("log.dat"));
    if ok.is_none() || !wrap(&[(&cd, &data), (&cl, &log)]) {
        crate::strict::missing("mkfs.xfs, cryptsetup and python cryptography");
        return;
    }
    let app = unlock(&cd);
    let t = app.target.as_ref().expect("the volume opened");
    assert_eq!(t.kind(), "xfs");
    assert!(t.writable(), "the log container was found: the volume is writable: {} / {:?} / {:?}", app.status, app.opened.as_ref().map(|o| o.members.clone()), t.info().warnings);
    assert_eq!(app.opened.as_ref().unwrap().members.len(), 2);
}

#[test]
fn the_app_joins_an_f2fs_volume_inside_luks_by_the_names_and_by_the_sizes() {
    for by_name in [true, false] {
        let d = Folder::new(if by_name { "lf2n" } else { "lf2s" });
        // Distinct sizes, so that the sizes alone tell the devices apart.
        let sizes = [160, 176, 192];
        for (i, mib) in sizes.iter().enumerate() {
            d.file(&format!("d{i}.img"), *mib);
        }
        let ok = Command::new("mkfs.f2fs")
            .args(["-q", "-f", "-c", "d1.img", "-c", "d2.img", "d0.img"])
            .current_dir(&d.0)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let plain: Vec<PathBuf> = (0..3).map(|i| d.0.join(format!("d{i}.img"))).collect();
        let held: Vec<PathBuf> = if by_name {
            (0..3).map(|i| d.0.join(format!("sub{i}")).join(format!("d{i}.img"))).collect()
        } else {
            (0..3).map(|i| d.0.join(format!("c{i}.luks"))).collect()
        };
        if by_name {
            for h in &held {
                std::fs::create_dir_all(h.parent().unwrap()).unwrap();
            }
        }
        let pairs: Vec<(&PathBuf, &PathBuf)> = held.iter().zip(plain.iter()).collect();
        if !ok || !wrap(&pairs) {
            crate::strict::missing("mkfs.f2fs -c, cryptsetup and python cryptography");
            return;
        }
        if by_name {
            // The containers lie in one folder under the names of the
            // superblock (moved out of their own sub-folders).
            for (i, h) in held.iter().enumerate() {
                std::fs::rename(h, d.0.join(format!("d{i}.img"))).unwrap();
            }
        }
        let first = if by_name { d.0.join("d0.img") } else { held[0].clone() };
        let app = unlock(&first);
        let t = app.target.as_ref().expect("the volume opened over its containers");
        assert_eq!(t.kind(), "f2fs", "by_name={by_name}: {}", app.status);
        assert!(t.writable(), "by_name={by_name} {} {:?} {:?} {:?}", app.status, t.info().warnings, app.write_refused, app.opened.as_ref().map(|o| (o.members.len(), o.path.clone())));
        assert_eq!(app.opened.as_ref().unwrap().members.len(), 3, "by_name={by_name} {:?}", app.opened.as_ref().unwrap().members);
    }
}

#[test]
fn the_app_finds_the_ext4_journal_in_a_file_of_another_extension() {
    let d = Folder::new("ext4x");
    let (fs, jn) = (d.file("fs.img", 48), d.file("jn.journal", 8));
    let Some(lj) = run(Command::new("losetup").args(["-f", "--show"]).arg(&jn)) else {
        crate::strict::missing("loop devices");
        return;
    };
    let lf = run(Command::new("losetup").args(["-f", "--show"]).arg(&fs));
    let made = lf.as_ref().is_some_and(|lf| {
        run(Command::new("mke2fs").args(["-q", "-F", "-O", "journal_dev", "-b", "4096", &lj])).is_some()
            && run(Command::new("mke2fs").args(["-q", "-F", "-t", "ext4", "-b", "4096", "-J", &format!("device={lj}"), lf]))
                .is_some()
    });
    if let Some(lf) = &lf {
        let _ = Command::new("losetup").args(["-d", lf]).status();
    }
    let _ = Command::new("losetup").args(["-d", &lj]).status();
    if !made {
        crate::strict::missing("mke2fs with an external journal");
        return;
    }
    let app = open_app(&fs, true);
    assert!(app.target.as_ref().expect("opened").writable());
    assert_eq!(app.opened.as_ref().unwrap().members.len(), 1, "the .journal file was found");
}

#[test]
fn an_image_with_a_partition_table_and_no_linux_filesystem_says_so() {
    let d = Folder::new("nolinux");
    let img = d.file("disk.img", 4);
    let mut mbr = vec![0u8; 512];
    mbr[446 + 4] = 0x07; // NTFS/exFAT: not a Linux filesystem
    mbr[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
    mbr[446 + 12..446 + 16].copy_from_slice(&2048u32.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    use std::io::{Seek, Write};
    let mut f = std::fs::OpenOptions::new().write(true).open(&img).unwrap();
    f.seek(std::io::SeekFrom::Start(0)).unwrap();
    f.write_all(&mbr).unwrap();
    drop(f);
    let app = open_app(&img, false);
    assert!(app.target.is_none());
    assert_eq!(app.status, app.lang.tr("status.no_linux_partition"));
    // Nothing at all: the old message.
    let blank = d.file("blank.img", 4);
    let app = open_app(&blank, false);
    assert_eq!(app.status, app.lang.tr("status.no_fs"));
}

#[test]
fn the_app_joins_the_two_devices_of_an_apfs_fusion_container() {
    let t = PathBuf::from(std::env::var("RAWFS_APFSPROGS_NEW").unwrap_or("/home/claude/apfsb/src".into()));
    if !t.join("mkapfs/mkapfs").exists() {
        crate::strict::missing("mkapfs -F (apfsprogs of git)");
        return;
    }
    let d = Folder::new("fusion");
    d.file("main.img", 200);
    d.file("tier2.img", 100);
    let ok = Command::new(t.join("mkapfs/mkapfs"))
        .args(["-F", "tier2.img", "-B", "25600", "main.img"])
        .current_dir(&d.0)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    assert!(ok, "mkapfs -F");
    let app = open_app(&d.0.join("main.img"), true);
    let t = app.target.as_ref().expect("the container opened over its two devices");
    assert_eq!(t.kind(), "apfs");
    assert!(t.writable());
    assert_eq!(app.opened.as_ref().unwrap().members.len(), 2);
    // without the second device the container says what is missing
    std::fs::remove_file(d.0.join("tier2.img")).unwrap();
    let app = open_app(&d.0.join("main.img"), false);
    assert!(app.target.is_none());
    assert!(app.status.contains("tier 2") || app.status.contains("second"), "{}", app.status);
}

#[test]
fn the_app_asks_for_the_missing_device_of_an_f2fs_volume() {
    let d = Folder::new("f2fs-pick");
    for n in ["d0.img", "d1.img", "d2.img"] {
        d.file(n, 160);
    }
    let ok = Command::new("mkfs.f2fs")
        .args(["-q", "-f", "-c", "d1.img", "-c", "d2.img", "d0.img"])
        .current_dir(&d.0)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        crate::strict::missing("mkfs.f2fs -c");
        return;
    }
    let far = d.0.join("far");
    std::fs::create_dir_all(&far).unwrap();
    let moved = far.join("d2.img");
    std::fs::rename(d.0.join("d2.img"), &moved).unwrap();
    let mut app = open_app(&d.0.join("d0.img"), true);
    assert_eq!(app.needs_device(), Some("status.pick_member"), "status: {}", app.status);
    assert!(!app.target.as_ref().is_some_and(|t| t.writable()), "not writable without a device");
    // Cancelled picker: the volume stays read-only and the switch is off.
    assert!(!app.write_mode, "write mode must be off while a device is missing");
    assert_eq!(app.status, app.lang.tr("status.write_needs_devices"));
    // A wrong file (other size) is refused and nothing becomes writable.
    let wrong = d.file("wrong.img", 5);
    app.add_device(wrong.to_str().unwrap());
    assert_eq!(app.needs_device(), Some("status.pick_member"), "status: {}", app.status);
    assert!(!app.write_mode, "a wrong device must not turn writing on");
    assert!(!app.target.as_ref().is_some_and(|t| t.writable()), "wrong device: still read-only");
    assert_eq!(app.status, app.lang.tr("status.device_rejected").to_string());
    app.add_device(moved.to_str().unwrap());
    assert_eq!(app.needs_device(), None, "status: {}", app.status);
    let t = app.target.as_ref().expect("opened over its devices");
    assert!(t.writable(), "writable once all devices are there");
    assert_eq!(app.opened.as_ref().unwrap().members.len(), 3);
    app.close_target();
}
