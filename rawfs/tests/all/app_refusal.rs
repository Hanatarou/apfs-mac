//! A refused write lists every reason, and the volume information shows the
//! reasons (and what causes them) as the red items that block writing.

use rawfscore::App;

use crate::zfs_common::fixtures;

fn open(name: &str, write: bool) -> Option<App> {
    let img = fixtures().join(name);
    if !img.exists() {
        crate::strict::missing(name);
        return None;
    }
    let mut app = App::default();
    app.source_path = img.to_string_lossy().into_owned();
    app.write_mode = write;
    app.open_source();
    Some(app)
}

#[test]
fn a_refused_write_says_why_and_the_info_shows_it_in_red() {
    // An HFS+ volume without a journal is never written.
    let Some(app) = open("hfsplus-linux.img", true) else { return };
    assert!(app.target.is_some(), "{}", app.status);
    assert!(!app.write_reasons.is_empty(), "the refusal has its reasons");
    assert!(
        app.write_reasons.iter().any(|r| r.to_lowercase().contains("journal")),
        "{:?}",
        app.write_reasons
    );
    let why = app.write_refused.clone().expect("the refusal is kept for the message");
    assert_eq!(why, app.write_reasons.join("\n"));
    let v = app.volume_info().unwrap();
    assert!(!v.writable && v.has_red(), "the journal line is red");
    let journal = v.rows.iter().position(|(_, val)| val == "none").expect("the journal line says none");
    assert!(v.red_rows.contains(&journal));
    assert!(v.reason.is_none(), "no extra line: the red row says it");
}

#[test]
fn a_volume_that_can_be_written_has_nothing_in_red() {
    let Some(app) = open("hfsplus-linux-w.img", true) else { return };
    assert!(app.target.as_ref().is_some_and(|t| t.writable()), "{}", app.status);
    assert!(app.write_reasons.is_empty());
    let v = app.volume_info().unwrap();
    assert!(v.writable && !v.has_red());
}

#[test]
fn the_blockers_are_listed_even_when_write_mode_is_off() {
    let Some(app) = open("hfsplus-linux.img", false) else { return };
    let v = app.volume_info().unwrap();
    assert!(!v.writable && v.has_red());
}
