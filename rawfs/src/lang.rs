//! Localization layer.
//!
//! Dictionaries live in `lang/<locale>.toml` and are embedded at compile
//! time. At runtime an external `lang/<locale>.toml` next to the executable
//! overrides the embedded strings — the same portable scheme used by the
//! reference project. English (`en-US`) is the fallback for missing keys.

use std::collections::HashMap;

/// Locale tags supported by the embedded dictionaries, in menu order.
pub const SUPPORTED: &[&str] = &[
    "en-US", "pt-BR", "es-ES", "fr-FR", "de-DE", "it-IT", "nl-NL", "ru-RU", "zh-CN", "ja-JP",
];

/// Names shown in the language menu, in each language itself.
pub const DISPLAY_NAMES: &[&str] = &[
    "English",
    "Português (Brasil)",
    "Español",
    "Français",
    "Deutsch",
    "Italiano",
    "Nederlands",
    "Русский",
    "中文（简体）",
    "日本語",
];

const EMBEDDED_EN: &str = include_str!("../lang/en-US.toml");
const EMBEDDED_PT: &str = include_str!("../lang/pt-BR.toml");
const EMBEDDED_ES: &str = include_str!("../lang/es-ES.toml");
const EMBEDDED_FR: &str = include_str!("../lang/fr-FR.toml");
const EMBEDDED_DE: &str = include_str!("../lang/de-DE.toml");
const EMBEDDED_IT: &str = include_str!("../lang/it-IT.toml");
const EMBEDDED_NL: &str = include_str!("../lang/nl-NL.toml");
const EMBEDDED_RU: &str = include_str!("../lang/ru-RU.toml");
const EMBEDDED_ZH: &str = include_str!("../lang/zh-CN.toml");
const EMBEDDED_JA: &str = include_str!("../lang/ja-JP.toml");

fn embedded(locale: &str) -> &'static str {
    match locale {
        "pt-BR" => EMBEDDED_PT,
        "es-ES" => EMBEDDED_ES,
        "fr-FR" => EMBEDDED_FR,
        "de-DE" => EMBEDDED_DE,
        "it-IT" => EMBEDDED_IT,
        "nl-NL" => EMBEDDED_NL,
        "ru-RU" => EMBEDDED_RU,
        "zh-CN" => EMBEDDED_ZH,
        "ja-JP" => EMBEDDED_JA,
        _ => EMBEDDED_EN,
    }
}

/// A loaded dictionary.
#[derive(Debug, Clone)]
pub struct Lang {
    strings: HashMap<String, String>,
    /// The engine's error messages, as the engine writes them (English).
    errors: Vec<Pattern>,
}

/// A message with numbered holes: the literal pieces around them.
#[derive(Debug, Clone)]
struct Pattern {
    key: String,
    /// One more than `holes`.
    lits: Vec<String>,
    holes: Vec<usize>,
}

impl Pattern {
    fn new(key: &str, template: &str) -> Pattern {
        let (mut lits, mut holes) = (vec![String::new()], Vec::new());
        let mut rest = template;
        while let Some(c) = rest.chars().next() {
            let hole = rest.strip_prefix('{').and_then(|t| {
                let j = t.find('}')?;
                Some((t[..j].parse::<usize>().ok()?, &t[j + 1..]))
            });
            match hole {
                Some((n, after)) => {
                    holes.push(n);
                    lits.push(String::new());
                    rest = after;
                }
                None => {
                    if let Some(last) = lits.last_mut() {
                        last.push(c);
                    }
                    rest = &rest[c.len_utf8()..];
                }
            }
        }
        Pattern {
            key: key.to_string(),
            lits,
            holes,
        }
    }

    fn literal_len(&self) -> usize {
        self.lits.iter().map(String::len).sum()
    }

    /// What fills each hole, when `text` is this message.
    fn captures<'a>(&self, text: &'a str) -> Option<Vec<(usize, &'a str)>> {
        let mut rest = text.strip_prefix(self.lits[0].as_str())?;
        let mut out = Vec::new();
        for (i, &hole) in self.holes.iter().enumerate() {
            let lit = self.lits[i + 1].as_str();
            if i + 1 == self.holes.len() {
                out.push((hole, rest.strip_suffix(lit)?));
                rest = "";
            } else if lit.is_empty() {
                return None;
            } else {
                let j = rest.find(lit)?;
                out.push((hole, &rest[..j]));
                rest = &rest[j + lit.len()..];
            }
        }
        rest.is_empty().then_some(out)
    }
}

/// Replaces `old` where it follows a number ("3 files").
fn swap_counted(text: &str, old: &str, new: &str) -> String {
    if old.is_empty() {
        return text.to_string();
    }
    let needle = format!(" {old}");
    let mut parts = text.split(needle.as_str());
    let mut out = parts.next().unwrap_or("").to_string();
    for part in parts {
        let number = out.ends_with(|c: char| c.is_ascii_digit());
        out.push(' ');
        out.push_str(if number { new } else { old });
        out.push_str(part);
    }
    out
}

/// The patterns of the keys `wanted`, the most specific first.
fn patterns(strings: &HashMap<String, String>, wanted: impl Fn(&str) -> bool) -> Vec<Pattern> {
    let mut out: Vec<Pattern> = strings
        .iter()
        .filter(|(k, _)| wanted(k))
        .map(|(k, v)| Pattern::new(k, v))
        .filter(|p| p.literal_len() >= 3)
        .collect();
    out.sort_by(|a, b| {
        b.literal_len()
            .cmp(&a.literal_len())
            .then_with(|| a.key.cmp(&b.key))
    });
    out
}

impl Lang {
    /// Loads a locale: embedded baseline, then external overrides from
    /// `lang/<locale>.toml` next to the executable when present.
    pub fn load(locale: &str) -> Lang {
        let mut strings: HashMap<String, String> = parse(embedded("en-US")).into_iter().collect();
        for (k, v) in parse(embedded(locale)) {
            strings.insert(k, v);
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let p = dir.join("lang").join(format!("{locale}.toml"));
                if let Ok(text) = std::fs::read_to_string(p) {
                    for (k, v) in parse(&text) {
                        strings.insert(k, v);
                    }
                }
            }
        }
        let english: HashMap<String, String> = parse(embedded("en-US")).into_iter().collect();
        let errors = patterns(&english, |k| k.starts_with("err."));
        Lang { strings, errors }
    }

    /// English fallback instance.
    pub fn english() -> Lang {
        Lang::load("en-US")
    }

    /// Translates a key; returns the key itself when missing.
    pub fn tr(&self, key: &str) -> String {
        self.strings
            .get(key)
            .cloned()
            .unwrap_or_else(|| key.to_string())
    }

    /// `text` rewritten in this language, when it is one of `from`'s
    /// messages; what fills its holes is rewritten too.
    fn rewrite(&self, from: &[Pattern], text: &str, depth: u32) -> Option<String> {
        if depth > 4 {
            return None;
        }
        // A pattern that opens with a hole would swallow the prefix of a
        // longer message ("corrupted structure: ..."): the others go first,
        // and these only serve for what fills the hole of another message.
        let found = from
            .iter()
            .filter(|p| !p.lits[0].is_empty())
            .chain(from.iter().filter(|p| depth > 0 && p.lits[0].is_empty()))
            .find_map(|p| p.captures(text).map(|c| (p, c)));
        let (p, caps) = found?;
        let target = Pattern::new(&p.key, &self.tr(&p.key));
        let mut out = target.lits[0].clone();
        for (i, hole) in target.holes.iter().enumerate() {
            if let Some((_, cap)) = caps.iter().find(|(h, _)| h == hole) {
                match self.rewrite(from, cap, depth + 1) {
                    Some(t) => out.push_str(&t),
                    None => out.push_str(cap),
                }
            }
            out.push_str(&target.lits[i + 1]);
        }
        Some(out)
    }

    /// A message for the screen: the engine's English error at its end (the
    /// whole of it, or what follows a ": ") is put in this language.
    pub fn shown(&self, text: &str) -> String {
        let wide = '\u{FF1A}'; // the colon of Chinese and Japanese text
        let starts = std::iter::once(0)
            .chain(text.match_indices(": ").map(|(i, _)| i + 2))
            .chain(text.match_indices(wide).map(|(i, _)| i + wide.len_utf8()));
        for start in starts {
            let tail = &text[start..];
            // A pattern that opens with a hole would swallow any prefix; it
            // only matters inside another message.
            let opens = self
                .errors
                .iter()
                .any(|p| !p.lits[0].is_empty() && tail.starts_with(p.lits[0].as_str()));
            if !opens {
                continue;
            }
            if let Some(t) = self.rewrite(&self.errors, tail, 0) {
                return format!("{}{t}", &text[..start]);
            }
        }
        text.to_string()
    }

    /// A fixed message of `old`, in this language.
    fn same(&self, old: &Lang, text: &str) -> Option<String> {
        let key = old
            .strings
            .iter()
            .filter(|(k, v)| !k.starts_with("err.") && v.as_str() == text)
            .map(|(k, _)| k)
            .min_by_key(|k| (!k.starts_with("status."), (*k).clone()))?;
        Some(self.tr(key))
    }

    /// A log line or status written while `old` was the language, put in
    /// this one. Engine errors stay as stored (English): `shown` translates
    /// them when they are drawn.
    pub fn relocalize(&self, old: &Lang, text: &str) -> String {
        let is_error = self
            .errors
            .iter()
            .any(|p| !p.lits[0].is_empty() && p.captures(text).is_some());
        if is_error {
            return text.to_string();
        }
        if let Some(t) = self.same(old, text) {
            return t;
        }
        let from = patterns(&old.strings, |k| {
            ["log.", "ui.log_", "status.", "badge.", "elevate."]
                .iter()
                .any(|p| k.starts_with(p))
        });
        let found = from
            .iter()
            .filter(|p| !p.holes.is_empty())
            .find_map(|p| p.captures(text).map(|c| (p, c)));
        if let Some((p, caps)) = found {
            let target = Pattern::new(&p.key, &self.tr(&p.key));
            let mut out = target.lits[0].clone();
            for (i, hole) in target.holes.iter().enumerate() {
                if let Some((_, cap)) = caps.iter().find(|(h, _)| h == hole) {
                    out.push_str(&self.same(old, cap).unwrap_or_else(|| cap.to_string()));
                }
                out.push_str(&target.lits[i + 1]);
            }
            return out;
        }
        // Put together on the fly: a fixed message followed by details.
        let head = old
            .strings
            .iter()
            .filter(|(k, v)| {
                k.starts_with("status.")
                    && !v.is_empty()
                    && text
                        .strip_prefix(v.as_str())
                        .is_some_and(|r| r.starts_with(' ') || r.starts_with(':'))
            })
            .max_by_key(|(_, v)| v.len());
        let (mut out, counted) = match head {
            Some((k, v)) => (
                format!("{}{}", self.tr(k), &text[v.len()..]),
                k == "status.imported" || k == "status.extracted",
            ),
            None => (
                text.to_string(),
                text.starts_with(|c: char| c.is_ascii_digit()),
            ),
        };
        if counted {
            for key in [
                "status.items",
                "ui.files_word",
                "ui.folders_word",
                "ui.skipped_word",
            ] {
                out = swap_counted(&out, &old.tr(key), &self.tr(key));
            }
        }
        out
    }
}

/// Parses the minimal TOML subset used by the dictionaries:
/// `[section]` headers prefix keys and `key = "value"` lines carry strings.
fn parse(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let mut value = v.trim().to_string();
        if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
            value = value[1..value.len() - 1].to_string();
        }
        // minimal escapes
        let value = value
            .replace("\\n", "\n")
            .replace("\\\"", "\"")
            .replace("\\\\", "\\");
        let full = if section.is_empty() {
            key.to_string()
        } else {
            format!("{section}.{key}")
        };
        out.push((full, value));
    }
    out
}

/// Detects the system locale (Unix env vars; Windows defaults to en-US
/// unless the settings file says otherwise — the user can always switch
/// in File > Language).
pub fn detect_system_locale() -> String {
    let vars = ["LC_ALL", "LC_MESSAGES", "LANG"];
    for v in vars {
        if let Ok(lang) = std::env::var(v) {
            let tag = normalize_tag(&lang);
            if SUPPORTED.contains(&tag.as_str()) {
                return tag;
            }
            // language-only match (e.g. de_AT → de-DE)
            let prefix = &tag[..2.min(tag.len())];
            for s in SUPPORTED {
                if s.starts_with(prefix) {
                    return (*s).to_string();
                }
            }
        }
    }
    "en-US".to_string()
}

/// Turns `pt_BR.UTF-8` into `pt-BR`.
fn normalize_tag(raw: &str) -> String {
    let base = raw.split('.').next().unwrap_or(raw);
    let base = base.trim();
    let mut parts = base.split(['_', '-']);
    let lang = parts.next().unwrap_or("en").to_lowercase();
    match parts.next() {
        Some(region) if region.len() == 2 => format!("{lang}-{}", region.to_uppercase()),
        _ => lang,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_errors_follow_the_language() {
        let fr = Lang::load("fr-FR");
        let shown = fr.shown("ext4: write refused for safety: directory is not empty");
        assert!(shown.starts_with("ext4: écriture refusée"), "{shown}");
        assert!(!shown.contains("directory"), "{shown}");
        let again = fr.relocalize(&Lang::english(), "3 disk(s) visible");
        assert_eq!(again, "3 disque(s) visible(s)");
        let error = "write refused for safety: directory is not empty";
        assert_eq!(fr.relocalize(&Lang::english(), error), error);
        let status = Lang::english().relocalize(&fr, &fr.tr("status.verify_ok"));
        assert_eq!(status, Lang::english().tr("status.verify_ok"));
    }

    /// Fills the holes of `template` with distinct numbers (hole n gets 9n).
    fn filled(template: &str) -> String {
        let mut out = String::new();
        let mut rest = template;
        while let Some(c) = rest.chars().next() {
            let hole = rest.strip_prefix('{').and_then(|t| {
                let j = t.find('}')?;
                Some((t[..j].parse::<usize>().ok()?, &t[j + 1..]))
            });
            match hole {
                Some((n, after)) => {
                    out.push_str(&format!("9{n}"));
                    rest = after;
                }
                None => {
                    out.push(c);
                    rest = &rest[c.len_utf8()..];
                }
            }
        }
        out
    }

    fn hole_list(template: &str) -> Vec<usize> {
        let mut v = Pattern::new("x", template).holes;
        v.sort_unstable();
        v
    }

    /// The messages of the newer engines (keys after e214): every language
    /// translates each one, keeps its holes, and no other pattern shadows it.
    #[test]
    fn newer_engine_errors_are_translated_everywhere() {
        let english: Vec<(String, String)> = parse(EMBEDDED_EN)
            .into_iter()
            .filter(|(k, _)| {
                k.strip_prefix("err.e")
                    .and_then(|n| n.parse::<u32>().ok())
                    .is_some_and(|n| n >= 215)
            })
            .collect();
        assert!(english.len() > 200, "only {} messages", english.len());
        let mut seen = std::collections::HashSet::new();
        for (k, v) in &english {
            assert!(seen.insert(v.clone()), "{k}: duplicate message {v}");
        }
        let mut same = 0;
        for tag in SUPPORTED.iter().filter(|t| **t != "en-US") {
            let lang = Lang::load(tag);
            let own: HashMap<String, String> = parse(embedded(tag)).into_iter().collect();
            for (k, en) in &english {
                let tr = own.get(k).unwrap_or_else(|| panic!("{tag}: {k} missing"));
                assert_eq!(hole_list(en), hole_list(tr), "{tag} {k}: {en} -> {tr}");
                let pattern = Pattern::new(k, en);
                // A message that is only a few technical words around its
                // holes ("xfs: {0}", "checkpoint {0}: {1}") can read the
                // same in a language.
                let wrapper = !pattern.holes.is_empty() && pattern.literal_len() <= 24;
                if tr == en {
                    assert!(wrapper, "{tag} {k}: not translated: {en}");
                    same += 1;
                }
                let input = filled(en);
                let expected = filled(tr);
                // A message that opens with a hole is only found inside
                // another one, as `write refused for safety: ...`.
                let opens_with_hole = en.starts_with('{');
                let text = if opens_with_hole {
                    format!("write refused for safety: {input}")
                } else {
                    input.clone()
                };
                let shown = lang.shown(&text);
                if opens_with_hole {
                    assert!(
                        shown.ends_with(&expected),
                        "{tag} {k}: {shown} / {expected}"
                    );
                } else {
                    assert_eq!(shown, expected, "{tag} {k}: {en}");
                }
                if tr != en {
                    assert_ne!(shown, text, "{tag} {k}");
                }
                // Inside the usual wrappers too.
                let wrapped = lang.shown(&format!("corrupted structure: {text}"));
                assert!(wrapped.ends_with(&expected), "{tag} {k}: {wrapped}");
                assert!(
                    !wrapped.contains("corrupted structure"),
                    "{tag} {k}: {wrapped}"
                );
            }
        }
        assert!(
            same < 60 * (SUPPORTED.len() - 1),
            "{same} messages left in English"
        );
    }

    #[test]
    fn english_has_all_sections() {
        let lang = Lang::english();
        assert_ne!(lang.tr("menu.file"), "menu.file");
        assert_ne!(lang.tr("menu.help.about"), "menu.help.about");
        assert_ne!(lang.tr("toolbar.open"), "toolbar.open");
    }

    #[test]
    fn every_locale_covers_english_keys() {
        let en = parse(EMBEDDED_EN);
        for tag in SUPPORTED {
            let keys = parse(embedded(tag));
            assert_eq!(
                keys.len(),
                en.len(),
                "locale {tag} has a different key count than en-US"
            );
        }
    }

    #[test]
    fn normalize() {
        assert_eq!(normalize_tag("pt_BR.UTF-8"), "pt-BR");
        assert_eq!(normalize_tag("de"), "de");
        assert_eq!(normalize_tag("fr_FR"), "fr-FR");
    }
}
