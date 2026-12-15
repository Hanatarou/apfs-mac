//! The folder chooser of the volume: a menu that walks down the folders one
//! level at a time. The first item chooses the folder shown, the second goes
//! up, the rest are its folders.
use crate::appwin;
use crate::menu::{self, Item};

/// Most folders listed at once (the rest are not offered).
const MAX_FOLDERS: usize = 60;

/// Folder that follows `path` when going down into `name`.
fn down(path: &str, name: &str) -> String {
    if path == "/" {
        format!("/{name}")
    } else {
        format!("{path}/{name}")
    }
}

/// Folder above `path`.
fn up(path: &str) -> String {
    crate::util::parent_dir(path)
}

/// Lets the person walk the folders of the open volume from `start`; the menu
/// opens with its corner at the screen point (x, y). Returns the folder
/// chosen, or `None` when the menu is dismissed.
pub fn pick(start: &str, x: i32, y: i32, min_w: i32) -> Option<String> {
    let mut path = start.trim().replace('\\', "/");
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    while path.len() > 1 && path.ends_with('/') {
        path.pop();
    }
    if !appwin::with_app(|app| app.folder_exists(&path)) {
        path = "/".to_string();
    }
    loop {
        let folders = appwin::with_app(|app| app.subfolders(&path));
        let mut items = vec![Item::new(&format!(
            "{}: {path}",
            appwin::tr("dialog.pick_here")
        ))];
        let mut at_root = true;
        if path != "/" {
            items.push(Item::new(&format!(
                "\u{2191}  {}",
                appwin::tr("dialog.pick_up")
            )));
            at_root = false;
        }
        items.push(Item::sep());
        let first = items.len();
        for name in folders.iter().take(MAX_FOLDERS) {
            items.push(Item::new(&format!("{name}  \u{203A}")));
        }
        let picked = menu::pick(items, x, y, min_w)?;
        if picked == 0 {
            return Some(path);
        }
        if !at_root && picked == 1 {
            path = up(&path);
        } else if picked >= first {
            if let Some(name) = folders.get(picked - first) {
                path = down(&path, name);
            }
        }
    }
}
