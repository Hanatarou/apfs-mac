//! fs_zfs_props — dataset properties given when a dataset is created: the
//! names, the value syntax and the numeric codes the kernel stores in the
//! props ZAP (`zfs_prop.c`, `sys/fs/zfs.h`, `sys/zfs_ioctl.h`).

use super::ZfsFs;
use crate::fs_core::{FsError, Result};

/// A property value as stored.
#[derive(Clone, Debug, PartialEq)]
pub enum PVal {
    Num(u64),
    Str(String),
}

fn bad(m: impl Into<String>) -> FsError {
    FsError::WriteRefused(m.into())
}

const ONOFF: &[(&str, u64)] = &[("off", 0), ("on", 1)];

/// Enumerated properties: name and the accepted words.
fn table(name: &str) -> Option<&'static [(&'static str, u64)]> {
    Some(match name {
        "atime" | "relatime" | "exec" | "setuid" | "devices" | "readonly" | "nbmand" | "vscan" => {
            ONOFF
        }
        "canmount" => &[("off", 0), ("on", 1), ("noauto", 2)],
        "logbias" => &[("latency", 0), ("throughput", 1)],
        "sync" => &[("standard", 0), ("always", 1), ("disabled", 2)],
        "xattr" => &[("off", 0), ("dir", 1), ("on", 2), ("sa", 2)],
        "primarycache" | "secondarycache" => &[("none", 0), ("metadata", 1), ("all", 2)],
        "snapdir" => &[("hidden", 0), ("visible", 1), ("disabled", 2)],
        "acltype" => &[
            ("off", 0),
            ("posix", 1),
            ("nfsv4", 2),
            ("disabled", 0),
            ("noacl", 0),
            ("posixacl", 1),
        ],
        "aclmode" => &[("discard", 0), ("groupmask", 2), ("passthrough", 3), ("restricted", 4)],
        "aclinherit" => &[
            ("discard", 0),
            ("noallow", 1),
            ("restricted", 4),
            ("passthrough", 3),
            ("secure", 4),
            ("passthrough-x", 5),
        ],
        "redundant_metadata" => &[("all", 0), ("most", 1), ("some", 2), ("none", 3)],
        "dnodesize" => &[
            ("legacy", 0),
            ("auto", 1),
            ("1k", 1024),
            ("2k", 2048),
            ("4k", 4096),
            ("8k", 8192),
            ("16k", 16384),
        ],
        "direct" => &[("disabled", 0), ("standard", 1), ("always", 2)],
        "copies" => &[("1", 1), ("2", 2), ("3", 3)],
        "checksum" => &[
            ("on", 1),
            ("off", 2),
            ("fletcher2", 6),
            ("fletcher4", 7),
            ("sha256", 8),
            ("sha512", 11),
            ("skein", 12),
            ("edonr", 13),
            ("blake3", 14),
        ],
        _ => return None,
    })
}

/// The pool feature a value needs, if any.
fn needs_feature(name: &str, v: u64) -> Option<&'static str> {
    match name {
        "compression" => match v & 0x7f {
            15 => Some("org.illumos:lz4_compress"),
            16 => Some("org.freebsd:zstd_compress"),
            _ => None,
        },
        "checksum" => match v {
            11 => Some("org.illumos:sha512"),
            12 => Some("org.illumos:skein"),
            13 => Some("org.illumos:edonr"),
            14 => Some("org.openzfs:blake3"),
            _ => None,
        },
        "dnodesize" if v != 0 => Some("org.zfsonlinux:large_dnode"),
        _ => None,
    }
}

/// `compression`: on=1 off=2 lzjb=3 gzip-N=4+N (gzip = gzip-6) zle=14 lz4=15
/// zstd=16, zstd-N = 16 | N<<7.
fn compression(v: &str) -> Option<u64> {
    Some(match v {
        "on" => 1,
        "off" => 2,
        "lzjb" => 3,
        "gzip" => 10,
        "zle" => 14,
        "lz4" => 15,
        "zstd" => 16,
        _ => {
            if let Some(n) = v.strip_prefix("gzip-") {
                let n: u64 = n.parse().ok().filter(|n| (1..=9).contains(n))?;
                return Some(4 + n);
            }
            let n: u64 = v.strip_prefix("zstd-")?.parse().ok().filter(|n| (1..=19).contains(n))?;
            16 | (n << 7)
        }
    })
}

/// A size such as `10G`, `512k`, `1.5M` (powers of 1024), or `none` (0).
pub fn parse_size(v: &str) -> Option<u64> {
    let v = v.trim();
    if v.eq_ignore_ascii_case("none") {
        return Some(0);
    }
    let v = v.strip_suffix(['b', 'B']).unwrap_or(v);
    let (num, mult) = match v.chars().last()? {
        c @ ('k' | 'K' | 'm' | 'M' | 'g' | 'G' | 't' | 'T' | 'p' | 'P' | 'e' | 'E') => {
            let sh = match c.to_ascii_lowercase() {
                'k' => 10,
                'm' => 20,
                'g' => 30,
                't' => 40,
                'p' => 50,
                _ => 60,
            };
            (&v[..v.len() - 1], 1u128 << sh)
        }
        _ => (v, 1u128),
    };
    if num.is_empty() {
        return None;
    }
    let (whole, frac) = match num.split_once('.') {
        Some((w, f)) => (w, f),
        None => (num, ""),
    };
    if !whole.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if whole.is_empty() && frac.is_empty() {
        return None;
    }
    let w: u128 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
    let mut total = w.checked_mul(mult)?;
    if !frac.is_empty() {
        let f = &frac[..frac.len().min(12)];
        let fv: u128 = f.parse().ok()?;
        total = total.checked_add(fv.checked_mul(mult)? / 10u128.pow(f.len() as u32))?;
    }
    u64::try_from(total).ok()
}

/// The properties a new dataset may be given by name.
pub const NAMES: &[&str] = &[
    "mountpoint",
    "compression",
    "atime",
    "relatime",
    "exec",
    "setuid",
    "devices",
    "readonly",
    "nbmand",
    "vscan",
    "canmount",
    "recordsize",
    "checksum",
    "quota",
    "refquota",
    "reservation",
    "refreservation",
    "sync",
    "logbias",
    "primarycache",
    "secondarycache",
    "snapdir",
    "acltype",
    "aclmode",
    "aclinherit",
    "xattr",
    "dnodesize",
    "copies",
    "redundant_metadata",
    "direct",
    "comment",
];

fn feature_on(fs: &ZfsFs, name: &str) -> bool {
    fs.features.iter().any(|(n, _, _)| n == name)
}

/// Checks one `name=value` and gives the stored name and value.
pub fn parse(fs: &ZfsFs, name: &str, value: &str) -> Result<(String, PVal)> {
    let num = |v: u64| Ok((name.to_string(), PVal::Num(v)));
    if let Some(t) = table(name) {
        let v = t
            .iter()
            .find(|(w, _)| *w == value)
            .map(|(_, v)| *v)
            .ok_or_else(|| bad(format!("zfs: '{value}' is not a valid value of {name}")))?;
        if let Some(f) = needs_feature(name, v) {
            if !feature_on(fs, f) {
                return Err(bad(format!(
                    "zfs: {name}={value} needs the pool feature {f}, which is not enabled"
                )));
            }
        }
        return num(v);
    }
    match name {
        "compression" => {
            let v = compression(value)
                .ok_or_else(|| bad(format!("zfs: '{value}' is not a valid value of compression")))?;
            if let Some(f) = needs_feature(name, v) {
                if !feature_on(fs, f) {
                    return Err(bad(format!(
                        "zfs: compression={value} needs the pool feature {f}, which is not enabled"
                    )));
                }
            }
            num(v)
        }
        "mountpoint" => {
            if value == "none" || value == "legacy" || value.starts_with('/') {
                if value.len() > 1000 || value.contains('\0') {
                    return Err(bad("zfs: the mountpoint is not valid"));
                }
                Ok((name.to_string(), PVal::Str(value.to_string())))
            } else {
                Err(bad("zfs: the mountpoint must be an absolute path, none or legacy"))
            }
        }
        "comment" => {
            if value.len() > 8191 || value.contains('\0') {
                return Err(bad("zfs: the comment is too long"));
            }
            Ok((name.to_string(), PVal::Str(value.to_string())))
        }
        "recordsize" => {
            let v = parse_size(value)
                .filter(|v| (512..=1 << 20).contains(v) && v.is_power_of_two())
                .ok_or_else(|| {
                    bad("zfs: recordsize must be a power of two from 512 bytes to 1M")
                })?;
            if v > 128 << 10 && !feature_on(fs, "org.open-zfs:large_blocks") {
                return Err(bad(
                    "zfs: recordsize above 128K needs the pool feature org.open-zfs:large_blocks",
                ));
            }
            num(v)
        }
        "quota" | "refquota" | "reservation" | "refreservation" => {
            let v = parse_size(value)
                .ok_or_else(|| bad(format!("zfs: '{value}' is not a valid size for {name}")))?;
            num(v)
        }
        _ => Err(bad(format!("zfs: the property '{name}' cannot be set at creation here"))),
    }
}

/// Checks a whole list and returns what is stored; also checks that the
/// quota and the reservations agree (as `dsl_dir_set_*_check` do).
pub fn parse_all(fs: &ZfsFs, list: &[(String, String)]) -> Result<Vec<(String, PVal)>> {
    let mut out: Vec<(String, PVal)> = Vec::new();
    for (n, v) in list {
        if out.iter().any(|(m, _)| m == n) {
            return Err(bad(format!("zfs: the property '{n}' is given twice")));
        }
        out.push(parse(fs, n, v)?);
    }
    let get = |n: &str| {
        out.iter().find_map(|(m, v)| match v {
            PVal::Num(x) if m == n => Some(*x),
            _ => None,
        })
    };
    let (q, r) = (get("quota").unwrap_or(0), get("reservation").unwrap_or(0));
    if q != 0 && r > q {
        return Err(bad("zfs: the reservation is larger than the quota"));
    }
    let (rq, rr) = (get("refquota").unwrap_or(0), get("refreservation").unwrap_or(0));
    if rq != 0 && rr > rq {
        return Err(bad("zfs: the refreservation is larger than the refquota"));
    }
    if q != 0 && rr > q {
        return Err(bad("zfs: the refreservation is larger than the quota"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("10G"), Some(10 << 30));
        assert_eq!(parse_size("512k"), Some(512 << 10));
        assert_eq!(parse_size("1.5M"), Some(3 << 19));
        assert_eq!(parse_size("none"), Some(0));
        assert_eq!(parse_size("1x"), None);
        assert_eq!(parse_size("99999999E"), None);
        assert_eq!(parse_size(""), None);
    }

    #[test]
    fn compression_codes() {
        assert_eq!(compression("lz4"), Some(15));
        assert_eq!(compression("gzip"), Some(10));
        assert_eq!(compression("gzip-1"), Some(5));
        assert_eq!(compression("gzip-9"), Some(13));
        assert_eq!(compression("zstd-3"), Some(16 | 3 << 7));
        assert_eq!(compression("zstd-20"), None);
        assert_eq!(compression("zle"), Some(14));
    }
}
