//! The seam between the volume group and a VDO volume: finds the pool of a
//! `vdo` logical volume, opens the dm-vdo volume that lives in the pool's
//! data volume (once per volume group, so that the several segments of a
//! logical volume share one writer) and gives back the window of logical
//! space that the segment maps.

use super::*;
use crate::vdev_lvm::text::SegKind;
use crate::vdev_lvm::{Vg, share};
use std::sync::Weak;

/// Open volumes: (volume group identity, pool, writable, the volume).
static REGISTRY: Mutex<Vec<(usize, String, bool, Weak<VdoVolume>)>> = Mutex::new(Vec::new());

impl Vg {
    /// (data LV, header sectors) of the pool `pool`.
    fn vdo_pool(&self, pool: &str) -> Result<(&String, u64)> {
        let lv = self.meta.lv(pool).ok_or_else(|| FsError::NotFound(format!("LVM2: the logical volume '{pool}' does not exist")))?;
        lv.segments
            .iter()
            .find_map(|s| match &s.kind {
                SegKind::VdoPool { data, header_size, .. } => Some((data, *header_size)),
                _ => None,
            })
            .ok_or_else(|| FsError::Corrupt(format!("LVM2: '{pool}' is not a VDO pool")))
    }

    /// The data volume of the pool, which holds the VDO volume.
    pub(crate) fn vdo_data(&self, pool: &str) -> Result<String> {
        self.vdo_pool(pool).map(|(d, _)| d.clone())
    }

    /// The volumes a `vdo` volume is built on (none when `pool` is not a
    /// VDO pool).
    pub(crate) fn vdo_subvolumes(&self, pool: &str) -> Option<Vec<&String>> {
        let lv = self.meta.lv(pool)?;
        let mut v = Vec::new();
        for s in &lv.segments {
            match &s.kind {
                SegKind::VdoPool { data, .. } => v.push(data),
                _ => return None,
            }
        }
        (!v.is_empty()).then_some(v)
    }

    /// The window that starts `offset` extents into the logical space of
    /// `pool`, whose data volume is `data`: a device and a byte offset.
    pub(crate) fn vdo_open(&self, pool: &str, offset: u64, data: Dev, writable: bool) -> Result<(Dev, u64)> {
        let (_, header_sectors) = self.vdo_pool(pool)?;
        let bad = || FsError::Corrupt("LVM2: VDO window out of range".into());
        let off = offset
            .checked_mul(self.meta.extent_size)
            .and_then(|x| x.checked_add(header_sectors))
            .and_then(|x| x.checked_mul(512))
            .ok_or_else(bad)?;
        let id = &self.budget as *const _ as usize;
        let vol = {
            let mut reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            reg.retain(|r| r.3.strong_count() > 0);
            match reg.iter().find(|r| r.0 == id && r.1 == pool && r.2 == writable).and_then(|r| r.3.upgrade()) {
                Some(v) => v,
                None => {
                    let v = Arc::new(VdoVolume::open(data, writable)?);
                    reg.push((id, pool.to_string(), writable, Arc::downgrade(&v)));
                    v
                }
            }
        };
        Ok((share(Box::new(VdoSource::new(vol))), off))
    }
}
