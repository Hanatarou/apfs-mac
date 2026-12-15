//! LVM2 text metadata: the tokenizer/parser of the "Text Format Volume
//! Group" and the model of a volume group built from it
//! (`vgname { id, seqno, extent_size, physical_volumes {}, logical_volumes
//! { segments } }`).
//!
//! Input comes from disk and may be hostile: depth and size are bounded, no
//! number taken from the text sizes an allocation, and every failure is an
//! error (never a panic).

use crate::fs_core::{FsError, Result};

/// Deepest nesting of sections (and arrays) accepted.
const MAX_DEPTH: usize = 12;
/// Most entries of one array accepted.
const MAX_ARRAY: usize = 4096;
/// Largest extent size accepted, in 512-byte sectors (1 TiB).
const MAX_EXTENT_SECTORS: u64 = 1 << 31;
/// Most segments of one logical volume accepted.
const MAX_SEGMENTS: usize = 100_000;

pub(crate) fn bad(detail: impl std::fmt::Display) -> FsError {
    FsError::Corrupt(format!("LVM2: metadata text is not valid ({detail})"))
}

/// A value of the text format.
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    /// An integer.
    Int(i64),
    /// A quoted string.
    Str(String),
    /// A `[ ... ]` list.
    Arr(Vec<Val>),
}

/// A `name { ... }` block: its `key = value` lines and its sub-blocks, each
/// in the order of the text.
#[derive(Debug, Clone, Default)]
pub struct Section {
    /// `key = value` lines.
    pub vals: Vec<(String, Val)>,
    /// Nested blocks.
    pub subs: Vec<(String, Section)>,
}

impl Section {
    /// The value of `key`.
    pub fn get(&self, key: &str) -> Option<&Val> {
        self.vals.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// The integer `key`, when it is one (and not negative).
    pub fn int(&self, key: &str) -> Option<u64> {
        match self.get(key)? {
            Val::Int(i) => u64::try_from(*i).ok(),
            _ => None,
        }
    }

    /// The string `key`.
    pub fn str(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            Val::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The strings of the list `key` (non-strings are skipped).
    pub fn strs(&self, key: &str) -> Vec<String> {
        match self.get(key) {
            Some(Val::Arr(a)) => a
                .iter()
                .filter_map(|v| match v {
                    Val::Str(s) => Some(s.clone()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The sub-block `name`.
    pub fn sub(&self, name: &str) -> Option<&Section> {
        self.subs.iter().find(|(k, _)| k == name).map(|(_, s)| s)
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied().filter(|&c| c != 0)
    }

    fn skip(&mut self) {
        while let Some(&c) = self.b.get(self.i) {
            if c.is_ascii_whitespace() {
                self.i += 1;
            } else if c == b'#' {
                while self.b.get(self.i).is_some_and(|&c| c != b'\n') {
                    self.i += 1;
                }
            } else {
                break;
            }
        }
    }

    fn word(&mut self) -> Result<&str> {
        let start = self.i;
        while let Some(&c) = self.b.get(self.i) {
            if c == 0 || c.is_ascii_whitespace() || b"={}[],\"#".contains(&c) {
                break;
            }
            self.i += 1;
        }
        if self.i == start {
            return Err(bad(format!("unexpected character at byte {start}")));
        }
        std::str::from_utf8(&self.b[start..self.i]).map_err(|_| bad("name is not text"))
    }

    fn string(&mut self) -> Result<String> {
        // At the opening quote.
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let Some(&c) = self.b.get(self.i) else {
                return Err(bad("string without end"));
            };
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let Some(&n) = self.b.get(self.i) else {
                        return Err(bad("string without end"));
                    };
                    self.i += 1;
                    out.push(n);
                }
                0 => return Err(bad("string without end")),
                _ => out.push(c),
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    fn value(&mut self, depth: usize) -> Result<Val> {
        if depth > MAX_DEPTH {
            return Err(bad("lists nested too deep"));
        }
        self.skip();
        match self.peek() {
            Some(b'"') => Ok(Val::Str(self.string()?)),
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.skip();
                    match self.peek() {
                        Some(b']') => {
                            self.i += 1;
                            break;
                        }
                        Some(b',') => self.i += 1,
                        None => return Err(bad("list without end")),
                        _ => {
                            if items.len() >= MAX_ARRAY {
                                return Err(bad("list too long"));
                            }
                            items.push(self.value(depth + 1)?);
                        }
                    }
                }
                Ok(Val::Arr(items))
            }
            _ => {
                let w = self.word()?;
                // LVM2 writes some enumerations bare (`write_policy = sync`).
                Ok(w.parse::<i64>().map(Val::Int).unwrap_or_else(|_| Val::Str(w.to_string())))
            }
        }
    }

    fn body(&mut self, depth: usize) -> Result<Section> {
        if depth > MAX_DEPTH {
            return Err(bad("blocks nested too deep"));
        }
        let mut s = Section::default();
        loop {
            self.skip();
            match self.peek() {
                None => {
                    if depth == 0 {
                        return Ok(s);
                    }
                    return Err(bad("block without end"));
                }
                Some(b'}') => {
                    if depth == 0 {
                        return Err(bad("unmatched '}'"));
                    }
                    self.i += 1;
                    return Ok(s);
                }
                Some(_) => {
                    let key = self.word()?.to_string();
                    self.skip();
                    match self.peek() {
                        Some(b'=') => {
                            self.i += 1;
                            let v = self.value(0)?;
                            s.vals.push((key, v));
                        }
                        Some(b'{') => {
                            self.i += 1;
                            let sub = self.body(depth + 1)?;
                            s.subs.push((key, sub));
                        }
                        _ => return Err(bad(format!("'{key}' is followed by neither '=' nor '{{'"))),
                    }
                }
            }
        }
    }
}

/// Parses the text of the metadata area (up to its first NUL).
pub fn parse(text: &[u8]) -> Result<Section> {
    let mut p = Parser { b: text, i: 0 };
    p.body(0)
}

/// A physical volume of the volume group, as the metadata lists it.
#[derive(Debug, Clone)]
pub struct PvDef {
    /// Name inside the metadata ("pv0").
    pub name: String,
    /// The UUID without dashes (32 characters).
    pub uuid: String,
    /// Where the first extent starts, in sectors from the start of the PV.
    pub pe_start: u64,
    /// Number of extents.
    pub pe_count: u64,
    /// The device size the metadata recorded, in sectors.
    pub dev_size: u64,
    /// Marked missing when the metadata was written.
    pub missing: bool,
}

/// What one segment of a logical volume maps to.
#[derive(Debug, Clone)]
pub enum SegKind {
    /// `striped`: one area is a linear mapping; several are striped.
    Striped {
        /// Stripe size in sectors (0 with one area).
        stripe_size: u64,
        /// (PV or LV name, first extent) of each stripe.
        areas: Vec<(String, u64)>,
    },
    /// The legacy `mirror` (dm-mirror, with or without a log).
    Mirror {
        /// (sub-LV name, first extent) of each leg.
        legs: Vec<(String, u64)>,
        /// The log LV, if any (not read: the data legs decide).
        log: Option<String>,
    },
    /// `raid1` (dm-raid): `_rimage_` data LVs and `_rmeta_` superblock LVs.
    Raid1 {
        /// Data LVs, by leg.
        images: Vec<String>,
        /// Metadata LVs (dm-raid superblocks), by leg when present.
        metas: Vec<String>,
    },
    /// `raid0`, `raid4`, `raid5*`, `raid6*` and `raid10*` (dm-raid).
    RaidN(super::raid::RaidSeg),
    /// `thin-pool`.
    ThinPool {
        /// The metadata LV (`_tmeta`).
        metadata: String,
        /// The data LV (`_tdata`).
        data: String,
        /// The `transaction_id` the pool should be at.
        transaction_id: u64,
    },
    /// `thin`: a volume of a thin pool.
    Thin {
        /// The pool LV.
        pool: String,
        /// The device id inside the pool.
        device_id: u64,
        /// The pool `transaction_id` this volume was created in.
        transaction_id: u64,
        /// Read-only LV that supplies the blocks never written.
        external_origin: Option<String>,
    },
    /// `zero`: reads zeros.
    Zero,
    /// `error`: every access fails.
    Error,
    /// The old copy-on-write `snapshot`.
    Snapshot {
        /// The LV it is a snapshot of.
        origin: String,
        /// The LV that holds the exception store (`cow_store`, or
        /// `merging_store` while the snapshot is being merged).
        cow: String,
        /// Chunk size in sectors.
        chunk_size: u64,
        /// The snapshot is being merged into its origin.
        merging: bool,
    },
    /// `cache`, `cache-pool`, `writecache` and `integrity`: the segment as
    /// the text has it (read by `vdev_lvm_snap`).
    Ext {
        /// The segment type.
        ty: String,
        /// Its keys.
        sec: Section,
    },
    /// `vdo`: a volume of a VDO pool (a window of its logical space).
    Vdo {
        /// The pool LV.
        pool: String,
        /// First extent of the window, after the pool's header area.
        offset: u64,
    },
    /// `vdo-pool`: the dm-vdo volume that the `vdo` volumes live in.
    VdoPool {
        /// The data LV (`_vdata`), which starts with the VDO geometry block.
        data: String,
        /// Sectors kept at the start of the logical space for blkid.
        header_size: u64,
        /// Extents of logical space offered to the `vdo` volumes.
        virtual_extents: u64,
    },
    /// Any other type: not mapped here.
    Other(String),
}

/// One segment: extents `start .. start + count` of the LV.
#[derive(Debug, Clone)]
pub struct Seg {
    /// First extent of the LV.
    pub start: u64,
    /// Number of extents.
    pub count: u64,
    /// What it maps to.
    pub kind: SegKind,
}

/// A logical volume.
#[derive(Debug, Clone)]
pub struct LvDef {
    /// Name.
    pub name: String,
    /// `status` and `flags` of the LV.
    pub flags: Vec<String>,
    /// The segments in order, without gaps.
    pub segments: Vec<Seg>,
}

impl LvDef {
    /// Size in extents.
    pub fn extents(&self) -> u64 {
        self.segments.last().map_or(0, |s| s.start + s.count)
    }

    /// Whether the LV is one the user sees (`lvs` without `-a`).
    pub fn visible(&self) -> bool {
        self.flags.iter().any(|f| f == "VISIBLE")
    }
}

/// LVM2 writes the snapshot logical volume (the one of the origin's size
/// that has the `snapshot` segment) under the generated name `snapshotN`,
/// and the volume the user named holds the exception store (`cow_store`);
/// when LVM2 reads the metadata back, the snapshot takes the user's name and
/// the store is renamed. Do the same: the snapshot gets the name of its
/// store, and the store becomes `<name>-cow` (hidden anyway).
fn name_snapshots(lvs: &mut [LvDef]) {
    let generated = |n: &str| n.strip_prefix("snapshot").is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
    for i in 0..lvs.len() {
        if !generated(&lvs[i].name) {
            continue;
        }
        let cow = match lvs[i].segments.as_slice() {
            [Seg { kind: SegKind::Snapshot { cow, .. }, .. }] => cow.clone(),
            _ => continue,
        };
        let Some(c) = lvs.iter().position(|l| l.name == cow) else { continue };
        let mut renamed = format!("{cow}-cow");
        while lvs.iter().any(|l| l.name == renamed) {
            renamed.push('_');
        }
        lvs[c].name = renamed.clone();
        lvs[i].name = cow;
        if let [Seg { kind: SegKind::Snapshot { cow, .. }, .. }] = lvs[i].segments.as_mut_slice() {
            *cow = renamed;
        }
    }
}

/// The volume group: what the newest copy of the metadata says.
#[derive(Debug, Clone)]
pub struct VgMeta {
    /// Name.
    pub name: String,
    /// UUID without dashes.
    pub id: String,
    /// Sequence number: grows with every change of the metadata.
    pub seqno: u64,
    /// Extent size in sectors.
    pub extent_size: u64,
    /// `status` and `flags`.
    pub flags: Vec<String>,
    /// The physical volumes.
    pub pvs: Vec<PvDef>,
    /// The logical volumes.
    pub lvs: Vec<LvDef>,
}

fn strip_dashes(s: &str) -> String {
    s.chars().filter(|c| *c != '-').collect()
}

fn pairs(section: &Section, key: &str) -> Result<Vec<(String, u64)>> {
    let Some(Val::Arr(a)) = section.get(key) else {
        return Err(bad(format!("'{key}' is missing")));
    };
    if a.len() % 2 != 0 {
        return Err(bad(format!("'{key}' has an odd number of entries")));
    }
    let mut out = Vec::new();
    for p in a.chunks(2) {
        match (&p[0], &p[1]) {
            (Val::Str(n), Val::Int(e)) if *e >= 0 => out.push((n.clone(), *e as u64)),
            _ => return Err(bad(format!("'{key}' is not a list of name and extent"))),
        }
    }
    Ok(out)
}

fn segment(s: &Section) -> Result<Seg> {
    let start = s.int("start_extent").ok_or_else(|| bad("segment without start_extent"))?;
    let count = s.int("extent_count").ok_or_else(|| bad("segment without extent_count"))?;
    // LVM2 appends the segment type flags to the type ("cache+CACHE_USES_CACHEVOL").
    let ty = s.str("type").ok_or_else(|| bad("segment without type"))?;
    let ty = ty.split_once('+').map_or(ty, |(t, _)| t);
    let kind = match ty {
        "striped" => {
            let n = s.int("stripe_count").unwrap_or(1);
            let areas = pairs(s, "stripes")?;
            if n == 0 || areas.len() as u64 != n {
                return Err(bad("stripe_count does not match the stripes"));
            }
            let stripe_size = s.int("stripe_size").unwrap_or(0);
            if n > 1 && stripe_size == 0 {
                return Err(bad("striped segment without stripe_size"));
            }
            SegKind::Striped { stripe_size, areas }
        }
        "mirror" => {
            let legs = pairs(s, "mirrors")?;
            if legs.is_empty() {
                return Err(bad("mirror without legs"));
            }
            SegKind::Mirror { legs, log: s.str("mirror_log").map(str::to_string) }
        }
        "raid1" => {
            let names = s.strs("raids");
            let mut images = Vec::new();
            let mut metas = Vec::new();
            for n in names {
                if n.contains("_rmeta_") {
                    metas.push(n);
                } else {
                    images.push(n);
                }
            }
            if images.is_empty() {
                return Err(bad("raid1 without images"));
            }
            SegKind::Raid1 { images, metas }
        }
        "thin-pool" => SegKind::ThinPool {
            metadata: s.str("metadata").ok_or_else(|| bad("thin-pool without metadata"))?.to_string(),
            data: s.str("pool").ok_or_else(|| bad("thin-pool without pool"))?.to_string(),
            transaction_id: s.int("transaction_id").unwrap_or(0),
        },
        "thin" => SegKind::Thin {
            pool: s.str("thin_pool").ok_or_else(|| bad("thin without thin_pool"))?.to_string(),
            device_id: s.int("device_id").ok_or_else(|| bad("thin without device_id"))?,
            transaction_id: s.int("transaction_id").unwrap_or(0),
            external_origin: s.str("external_origin").map(str::to_string),
        },
        "zero" => SegKind::Zero,
        "error" => SegKind::Error,
        "snapshot" => {
            let merging = s.str("merging_store");
            SegKind::Snapshot {
                origin: s.str("origin").unwrap_or("").to_string(),
                cow: s.str("cow_store").or(merging).unwrap_or("").to_string(),
                chunk_size: s.int("chunk_size").unwrap_or(0),
                merging: merging.is_some(),
            }
        }
        "cache" | "cache-pool" | "writecache" | "integrity" => SegKind::Ext { ty: ty.to_string(), sec: s.clone() },
        "vdo" => SegKind::Vdo {
            pool: s.str("vdo_pool").ok_or_else(|| bad("vdo without vdo_pool"))?.to_string(),
            offset: s.int("vdo_offset").unwrap_or(0),
        },
        "vdo-pool" => SegKind::VdoPool {
            data: s.str("data").ok_or_else(|| bad("vdo-pool without data"))?.to_string(),
            header_size: s.int("header_size").unwrap_or(0),
            virtual_extents: s.int("virtual_extents").ok_or_else(|| bad("vdo-pool without virtual_extents"))?,
        },
        other => match super::raid::classify(other) {
            Some(flavor) => SegKind::RaidN(super::raid::RaidSeg::parse(s, other, flavor)?),
            None => SegKind::Other(other.to_string()),
        },
    };
    Ok(Seg { start, count, kind })
}

fn logical_volume(name: &str, s: &Section) -> Result<LvDef> {
    let mut flags = s.strs("status");
    flags.extend(s.strs("flags"));
    let mut segments = Vec::new();
    for (k, seg) in &s.subs {
        if !k.starts_with("segment") {
            continue;
        }
        if segments.len() >= MAX_SEGMENTS {
            return Err(bad("too many segments"));
        }
        segments.push(segment(seg)?);
    }
    segments.sort_by_key(|s: &Seg| s.start);
    let mut next = 0u64;
    for g in &segments {
        if g.start != next || g.count == 0 {
            return Err(bad(format!("segments of '{name}' are not contiguous")));
        }
        next = g.start.checked_add(g.count).ok_or_else(|| bad("segment too large"))?;
    }
    Ok(LvDef { name: name.to_string(), flags, segments })
}

impl VgMeta {
    /// Reads the volume group out of the text of a metadata area.
    pub fn parse(text: &[u8]) -> Result<VgMeta> {
        let top = parse(text)?;
        // The volume group is the one block of the top level (the rest are
        // `contents`, `version`, `creation_host`...).
        let (name, vg) = top.subs.first().ok_or_else(|| bad("no volume group"))?;
        let extent_size = vg.int("extent_size").ok_or_else(|| bad("volume group without extent_size"))?;
        if extent_size == 0 || extent_size > MAX_EXTENT_SECTORS {
            return Err(bad("extent_size out of range"));
        }
        let id = strip_dashes(vg.str("id").unwrap_or(""));
        let seqno = vg.int("seqno").unwrap_or(0);
        let mut flags = vg.strs("status");
        flags.extend(vg.strs("flags"));
        let mut pvs = Vec::new();
        if let Some(sec) = vg.sub("physical_volumes") {
            for (n, p) in &sec.subs {
                let mut st = p.strs("status");
                st.extend(p.strs("flags"));
                pvs.push(PvDef {
                    name: n.clone(),
                    uuid: strip_dashes(p.str("id").ok_or_else(|| bad("physical volume without id"))?),
                    pe_start: p.int("pe_start").ok_or_else(|| bad("physical volume without pe_start"))?,
                    pe_count: p.int("pe_count").ok_or_else(|| bad("physical volume without pe_count"))?,
                    dev_size: p.int("dev_size").unwrap_or(0),
                    missing: st.iter().any(|f| f == "MISSING"),
                });
            }
        }
        let mut lvs = Vec::new();
        if let Some(sec) = vg.sub("logical_volumes") {
            for (n, l) in &sec.subs {
                lvs.push(logical_volume(n, l)?);
            }
        }
        name_snapshots(&mut lvs);
        Ok(VgMeta { name: name.clone(), id, seqno, extent_size, flags, pvs, lvs })
    }

    /// The logical volume `name`.
    pub fn lv(&self, name: &str) -> Option<&LvDef> {
        self.lvs.iter().find(|l| l.name == name)
    }

    /// The physical volume `name`.
    pub fn pv(&self, name: &str) -> Option<usize> {
        self.pvs.iter().position(|p| p.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"# Generated by LVM2 version 2.03.11(2) (2021-01-08): Mon Jan  1 00:00:00 2024

contents = "Text Format Volume Group"
version = 1

description = ""

creation_host = "host"	# Linux host 5.10
creation_time = 1700000000	# Tue Nov 14

vg0 {
	id = "AbCdEf-1234-5678-9abc-def0-1234-567890"
	seqno = 7
	format = "lvm2"
	status = ["RESIZEABLE", "READ", "WRITE"]
	flags = []
	extent_size = 8192
	max_lv = 0
	max_pv = 0

	physical_volumes {

		pv0 {
			id = "pvpvpv-aaaa-bbbb-cccc-dddd-eeee-ffffff"
			device = "/dev/sda1"	# Hint only

			status = ["ALLOCATABLE"]
			flags = []
			dev_size = 2097152
			pe_start = 2048
			pe_count = 255
		}
	}

	logical_volumes {

		root {
			id = "x"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 2

			segment1 {
				start_extent = 0
				extent_count = 10
				type = "striped"
				stripe_count = 1

				stripes = [
					"pv0", 0
				]
			}
			segment2 {
				start_extent = 10
				extent_count = 20
				type = "striped"
				stripe_count = 2
				stripe_size = 128

				stripes = [
					"pv0", 10,
					"pv0", 20
				]
			}
		}
	}
}
"#;

    #[test]
    fn parses_a_real_looking_text() {
        let m = VgMeta::parse(SAMPLE.as_bytes()).unwrap();
        assert_eq!(m.name, "vg0");
        assert_eq!(m.seqno, 7);
        assert_eq!(m.extent_size, 8192);
        assert_eq!(m.id, "AbCdEf123456789abcdef01234567890");
        assert_eq!(m.pvs[0].pe_start, 2048);
        let root = m.lv("root").unwrap();
        assert!(root.visible());
        assert_eq!(root.extents(), 30);
        assert!(matches!(&root.segments[1].kind, SegKind::Striped { stripe_size: 128, areas } if areas.len() == 2));
    }

    #[test]
    fn rejects_broken_text_without_panicking() {
        for t in ["vg {", "vg { a = [ }", "vg { a = \"x }", "} ", "vg { a b }", "vg { extent_size = 8192 } }"] {
            assert!(VgMeta::parse(t.as_bytes()).is_err(), "{t}");
        }
        let deep = "a {".repeat(100);
        assert!(parse(deep.as_bytes()).is_err());
    }

    #[test]
    fn gaps_between_segments_are_refused() {
        let t = SAMPLE.replace("start_extent = 10", "start_extent = 11");
        assert!(VgMeta::parse(t.as_bytes()).is_err());
    }
}
