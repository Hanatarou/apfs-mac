//! Copies the program's preview box, with the decoder's program made choosable.
fn main() {
    let from = "../src/bin/gui/previewbox.rs";
    println!("cargo:rerun-if-changed={from}");
    let text = std::fs::read_to_string(from).unwrap();
    let own = "std::env::current_exe().ok()?";
    assert_eq!(text.matches(own).count(), 1);
    std::fs::write("src/box.rs", text.replace(own, "crate::decoder_exe()?")).unwrap();
}
