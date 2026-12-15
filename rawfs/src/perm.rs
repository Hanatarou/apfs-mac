//! Permission bits as the window shows them: nine rwx boxes, three special
//! bits, the octal number and the `ls -l` text, all of the same mode, and
//! the named shortcuts.

/// setuid, setgid and sticky.
pub const SETUID: u16 = 0o4000;
pub const SETGID: u16 = 0o2000;
pub const STICKY: u16 = 0o1000;

/// The twelve boxes in the order of the window: owner, group and others
/// (read, write, execute each), then setuid, setgid and sticky.
pub const BITS: [u16; 12] = [
    0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001, SETUID, SETGID, STICKY,
];

/// The mode written in octal, as typed in the window.
pub fn to_octal(mode: u16) -> String {
    format!("{:o}", mode & 0o7777)
}

/// A mode typed in octal: one to four digits, 0 to 7. `None` when the text
/// is not one (empty, a digit 8 or 9, a sign, a fifth digit).
pub fn parse_octal(text: &str) -> Option<u16> {
    let t = text.trim();
    if t.is_empty() || t.len() > 4 || !t.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u16::from_str_radix(t, 8).ok()
}

/// The octal text of several entries whose modes differ: a digit where the
/// three bits of its place agree, `?` where they do not (`7??`), as
/// `symbolic_mixed` does for the letters. `mixed` holds the differing bits.
pub fn octal_mixed(mode: u16, mixed: u16) -> String {
    let mut out = String::new();
    for (i, shift) in [9u16, 6, 3, 0].into_iter().enumerate() {
        let (digit, differ) = ((mode >> shift) & 7, (mixed >> shift) & 7 != 0);
        if i == 0 && !differ && digit == 0 {
            continue; // no special bits: three digits, as usual
        }
        out.push(if differ {
            '?'
        } else {
            char::from(b'0' + digit as u8)
        });
    }
    out
}

/// The `ls -l` text of a mode: the type letter, then nine places, with `s`
/// and `t` (`S` and `T` when the execute bit under them is off).
pub fn symbolic(mode: u16, is_dir: bool) -> String {
    let mut out = String::with_capacity(10);
    out.push(if is_dir { 'd' } else { '-' });
    for (i, special) in [SETUID, SETGID, STICKY].into_iter().enumerate() {
        let shift = 6 - 3 * i as u16;
        let triple = (mode >> shift) & 7;
        out.push(if triple & 4 != 0 { 'r' } else { '-' });
        out.push(if triple & 2 != 0 { 'w' } else { '-' });
        let x = triple & 1 != 0;
        out.push(match (mode & special != 0, x) {
            (true, true) => {
                if i == 2 {
                    't'
                } else {
                    's'
                }
            }
            (true, false) => {
                if i == 2 {
                    'T'
                } else {
                    'S'
                }
            }
            (false, true) => 'x',
            (false, false) => '-',
        });
    }
    out
}

/// The `ls -l` text when some entries differ: every place a differing bit
/// belongs to shows `?` (the type letter is `type_char`).
pub fn symbolic_mixed(mode: u16, mixed: u16, type_char: char) -> String {
    let mut out: Vec<char> = symbolic(mode, false).chars().collect();
    out[0] = type_char;
    for (i, bit) in BITS.iter().enumerate() {
        if mixed & bit == 0 {
            continue;
        }
        let at = match i {
            0..=8 => 1 + i,
            9 => 3,  // setuid sits on the owner's execute place
            10 => 6, // setgid on the group's
            _ => 9,  // sticky on the others'
        };
        out[at] = '?';
    }
    out.into_iter().collect()
}

/// The words of `chmod` for bits to set and bits to clear (`u+rw,g-x,+t`).
pub fn chmod_words(set: u16, clear: u16) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (i, who) in ['u', 'g', 'o'].into_iter().enumerate() {
        let shift = 6 - 3 * i as u16;
        for (sign, bits) in [('+', set), ('-', clear)] {
            let mut letters = String::new();
            for (k, letter) in ['r', 'w', 'x'].into_iter().enumerate() {
                if bits & ((4 >> k) << shift) != 0 {
                    letters.push(letter);
                }
            }
            if (i == 0 && bits & SETUID != 0) || (i == 1 && bits & SETGID != 0) {
                letters.push('s');
            }
            if !letters.is_empty() {
                parts.push(format!("{who}{sign}{letters}"));
            }
        }
    }
    if set & STICKY != 0 {
        parts.push("+t".into());
    }
    if clear & STICKY != 0 {
        parts.push("-t".into());
    }
    parts.join(",")
}

/// A named shortcut: the key of its name in the dictionary and its mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preset {
    pub key: &'static str,
    pub mode: u16,
}

/// Shortcuts for files.
pub const FILE_PRESETS: [Preset; 10] = [
    Preset {
        key: "dialog.p_common",
        mode: 0o644,
    },
    Preset {
        key: "dialog.p_program",
        mode: 0o755,
    },
    Preset {
        key: "dialog.p_readonly",
        mode: 0o444,
    },
    Preset {
        key: "dialog.p_readonly_exec",
        mode: 0o555,
    },
    Preset {
        key: "dialog.p_private",
        mode: 0o600,
    },
    Preset {
        key: "dialog.p_private_exec",
        mode: 0o700,
    },
    Preset {
        key: "dialog.p_group",
        mode: 0o664,
    },
    Preset {
        key: "dialog.p_group_exec",
        mode: 0o775,
    },
    Preset {
        key: "dialog.p_group_read",
        mode: 0o640,
    },
    Preset {
        key: "dialog.p_all",
        mode: 0o777,
    },
];

/// Shortcuts for folders.
pub const DIR_PRESETS: [Preset; 6] = [
    Preset {
        key: "dialog.d_common",
        mode: 0o755,
    },
    Preset {
        key: "dialog.d_private",
        mode: 0o700,
    },
    Preset {
        key: "dialog.d_group",
        mode: 0o775,
    },
    Preset {
        key: "dialog.d_group_inherit",
        mode: 0o2775,
    },
    Preset {
        key: "dialog.d_public",
        mode: 0o1777,
    },
    Preset {
        key: "dialog.d_readonly",
        mode: 0o555,
    },
];

/// The index of the shortcut whose mode is `mode`, if any.
pub fn find_preset(list: &[Preset], mode: u16) -> Option<usize> {
    list.iter().position(|p| p.mode == mode & 0o7777)
}

/// Reads the names of a `/etc/passwd` or `/etc/group` text: the pairs
/// (number, name) in file order. Lines that are not `name:x:number:...` are
/// skipped.
pub fn parse_ids(text: &str) -> Vec<(u32, String)> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split(':');
            let name = f.next()?.trim();
            f.next()?;
            let id = f.next()?.trim().parse().ok()?;
            (!name.is_empty() && !name.starts_with('#')).then(|| (id, name.to_string()))
        })
        .collect()
}

/// The names to offer in a drop list: root first, then the people (number
/// 1000 or more, below 65534), then the system ones, at most `cap`, with
/// `keep` (the current one) always present.
pub fn offered_ids(all: &[(u32, String)], keep: u32, cap: usize) -> Vec<(u32, String)> {
    let mut out: Vec<(u32, String)> = Vec::new();
    let mut push = |item: &(u32, String)| {
        if out.len() < cap && !out.iter().any(|o| o.0 == item.0) {
            out.push(item.clone());
        }
    };
    all.iter().filter(|i| i.0 == 0).for_each(&mut push);
    all.iter()
        .filter(|i| (1000..65534).contains(&i.0))
        .for_each(&mut push);
    all.iter()
        .filter(|i| i.0 != 0 && i.0 < 1000)
        .for_each(&mut push);
    if let Some(cur) = all.iter().find(|i| i.0 == keep) {
        if !out.iter().any(|o| o.0 == keep) {
            out.pop();
            out.push(cur.clone());
        }
    }
    out
}

/// The equivalent commands for a window state, to show and copy.
pub fn commands(mode: u16, uid: u32, gid: u32, immutable: bool, append: bool) -> String {
    let mut s = format!("chmod {} · chown {uid}:{gid}", to_octal(mode));
    if immutable || append {
        s.push_str(" · chattr +");
        if immutable {
            s.push('i');
        }
        if append {
            s.push('a');
        }
    }
    s
}

/// The equivalent commands when only some things change in several entries
/// (`chmod` is the text after the command, empty for none).
pub fn commands_many(
    chmod: &str,
    uid: Option<u32>,
    gid: Option<u32>,
    immutable: Option<bool>,
    append: Option<bool>,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !chmod.is_empty() {
        parts.push(format!("chmod {chmod}"));
    }
    match (uid, gid) {
        (Some(u), Some(g)) => parts.push(format!("chown {u}:{g}")),
        (Some(u), None) => parts.push(format!("chown {u}")),
        (None, Some(g)) => parts.push(format!("chown :{g}")),
        (None, None) => {}
    }
    let (mut plus, mut minus) = (String::new(), String::new());
    for (flag, letter) in [(immutable, 'i'), (append, 'a')] {
        match flag {
            Some(true) => plus.push(letter),
            Some(false) => minus.push(letter),
            None => {}
        }
    }
    if !plus.is_empty() || !minus.is_empty() {
        let mut c = String::from("chattr");
        if !plus.is_empty() {
            c.push_str(&format!(" +{plus}"));
        }
        if !minus.is_empty() {
            c.push_str(&format!(" -{minus}"));
        }
        parts.push(c);
    }
    parts.join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octal_both_ways() {
        assert_eq!(to_octal(0o644), "644");
        assert_eq!(to_octal(0o2775), "2775");
        assert_eq!(to_octal(0), "0");
        for ok in ["0", "7", "644", "2775", " 755 ", "0644"] {
            assert!(parse_octal(ok).is_some(), "{ok}");
        }
        for bad in ["", "8", "9", "64a", "-1", "+1", "17777", "6 4"] {
            assert_eq!(parse_octal(bad), None, "{bad}");
        }
        assert_eq!(parse_octal("1777"), Some(0o1777));
    }

    #[test]
    fn text_matches_ls() {
        assert_eq!(symbolic(0o644, false), "-rw-r--r--");
        assert_eq!(symbolic(0o755, true), "drwxr-xr-x");
        assert_eq!(symbolic(0o4755, false), "-rwsr-xr-x");
        assert_eq!(symbolic(0o4644, false), "-rwSr--r--");
        assert_eq!(symbolic(0o2775, true), "drwxrwsr-x");
        assert_eq!(symbolic(0o2664, true), "drw-rwSr--");
        assert_eq!(symbolic(0o1777, true), "drwxrwxrwt");
        assert_eq!(symbolic(0o1776, true), "drwxrwxrwT");
        assert_eq!(symbolic(0, false), "----------");
    }

    #[test]
    fn every_mode_round_trips_through_the_boxes() {
        for mode in 0..=0o7777u16 {
            let boxes: Vec<bool> = BITS.iter().map(|b| mode & b != 0).collect();
            let back = BITS
                .iter()
                .zip(&boxes)
                .filter(|(_, on)| **on)
                .fold(0u16, |m, (b, _)| m | b);
            assert_eq!(back, mode);
            assert_eq!(parse_octal(&to_octal(mode)), Some(mode));
        }
    }

    #[test]
    fn shortcuts_are_unique_and_found() {
        for list in [&FILE_PRESETS[..], &DIR_PRESETS[..]] {
            for (i, p) in list.iter().enumerate() {
                assert_eq!(find_preset(list, p.mode), Some(i), "{}", p.key);
            }
        }
        assert_eq!(find_preset(&FILE_PRESETS, 0o123), None);
    }

    #[test]
    fn names_are_read_and_offered() {
        let ids = parse_ids(
            "root:x:0:0:r:/root:/bin/sh\n#c\nwww:x:33:33::/:/x\nbruno:x:1000:1000::/h:/b\nbad\n",
        );
        assert_eq!(
            ids,
            vec![
                (0, "root".into()),
                (33, "www".into()),
                (1000, "bruno".into())
            ]
        );
        let o = offered_ids(&ids, 33, 8);
        assert_eq!(o[0].1, "root");
        assert_eq!(o[1].1, "bruno");
        assert_eq!(o[2].1, "www");
        // The current one survives a small cap.
        assert!(offered_ids(&ids, 33, 2).iter().any(|i| i.0 == 33));
    }

    #[test]
    fn commands_say_the_marks() {
        assert_eq!(commands(0o640, 0, 0, false, false), "chmod 640 · chown 0:0");
        assert_eq!(
            commands(0o2775, 1000, 100, true, true),
            "chmod 2775 · chown 1000:100 · chattr +ia"
        );
    }

    #[test]
    fn mixed_text_and_commands() {
        assert_eq!(octal_mixed(0o755, 0), "755");
        assert_eq!(octal_mixed(0o700, 0o077), "7??");
        assert_eq!(octal_mixed(0o644, 0o020), "6?4");
        assert_eq!(octal_mixed(0o644, 0o4000), "?644");
        assert_eq!(octal_mixed(0o2755, 0), "2755");
        assert_eq!(symbolic_mixed(0o644, 0, '-'), "-rw-r--r--");
        assert_eq!(symbolic_mixed(0o644, 0o020, '-'), "-rw-r?-r--");
        assert_eq!(symbolic_mixed(0o644, 0o4000, '?'), "?rw?r--r--");
        assert_eq!(symbolic_mixed(0o755, 0o1, 'd'), "drwxr-xr-?");
        assert_eq!(chmod_words(0o020, 0), "g+w");
        assert_eq!(chmod_words(0o020, 0o001), "g+w,o-x");
        assert_eq!(chmod_words(0o4000 | 0o100, 0o2000), "u+xs,g-s");
        assert_eq!(chmod_words(STICKY, 0), "+t");
        assert_eq!(chmod_words(0, 0), "");
        assert_eq!(
            commands_many("g+w", None, Some(100), Some(true), Some(false)),
            "chmod g+w · chown :100 · chattr +i -a"
        );
        assert_eq!(commands_many("", Some(1), Some(2), None, None), "chown 1:2");
        assert_eq!(commands_many("", None, None, None, None), "");
    }
}
