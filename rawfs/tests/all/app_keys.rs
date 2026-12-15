//! The application side of encrypted volumes: opening one lists its locked
//! parts, a wrong secret changes nothing, a right one unlocks the part and is
//! kept (hidden) for the other handles of the volume.

use rawfscore::App;
use rawfscore::app::KeyRing;

use crate::zfs_common::fixtures;

#[test]
fn app_unlocks_one_part_and_keeps_the_secret_hidden() {
    let img = fixtures().join("crypt/zfs-enc.img");
    let keys = fixtures().join("crypt/zfs-enc.keys");
    let (Ok(text), true) = (std::fs::read_to_string(&keys), img.exists()) else {
        eprintln!("skipping: crypt/zfs-enc.img missing (run tools/make_crypt_zfs_linux.sh)");
        return;
    };
    let line = text
        .lines()
        .find(|l| l.split(' ').nth(1) == Some("passphrase"))
        .expect("a passphrase dataset");
    let mut f = line.splitn(3, ' ');
    let (dataset, _, secret) = (f.next().unwrap(), f.next().unwrap(), f.next().unwrap());

    let mut app = App::default();
    app.source_path = img.to_string_lossy().into_owned();
    app.write_mode = false;
    app.open_source();
    let before = app.locked_parts();
    assert!(!before.is_empty(), "the pool has locked datasets");
    let id = format!("zfs:{dataset}");
    assert!(before.iter().any(|p| p.id == id));

    // A wrong secret: refused, nothing unlocked, nothing kept.
    assert!(app.unlock_part(&id, "not the passphrase").is_err());
    assert_eq!(app.locked_parts().len(), before.len());
    assert!(app.opened.as_ref().unwrap().keys.is_empty());

    // The right one unlocks exactly that part and is kept.
    app.unlock_part(&id, secret).expect("unlock");
    let after = app.locked_parts();
    assert_eq!(after.len(), before.len() - 1);
    assert!(after.iter().all(|p| p.id != id));
    let ring = &app.opened.as_ref().unwrap().keys;
    assert_eq!(ring.iter().count(), 1);
    let shown = format!("{:?}", app.opened.as_ref().unwrap());
    assert!(!shown.contains(secret), "Debug must hide the secret");
    assert!(app.holds_keys());
    app.close_target();
    assert!(!app.holds_keys(), "the typed secret outlived the volume");
}

#[test]
fn key_ring_replaces_a_part_and_hides_secrets() {
    let mut ring = KeyRing::default();
    ring.add("p", "one");
    ring.add("p", "two");
    assert_eq!(ring.iter().collect::<Vec<_>>(), vec![("p", "two")]);
    assert!(!format!("{ring:?}").contains("two"));
}
