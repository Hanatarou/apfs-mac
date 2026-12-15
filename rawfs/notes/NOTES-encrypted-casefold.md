# Encrypted + casefolded folders (P3): write support

Done for ext4 and F2FS, checked against kernel-made images (`fixtures/crypt/crypt-images-cf.tar.xz`).

- Policy v2 only. Dirhash key = HKDF-SHA512 (zero salt) context 5 over the master key, info = the folder's nonce; two LE u64 → SipHash-2-4 of the casefolded plain name (plain name as is when it cannot be folded).
- ext4: hash (upper 32 bits, low bit cleared, EOF adjust) and minor hash (lower 32 bits) after every name except "." and "..". Such folders are written linear (indexed ones are downgraded; the downgrade had a latent bug with the kernel's stale tail pattern, fixed).
- F2FS: dentry hash = low 32 bits, no mask; the inode also keeps the hash after its name when `len+4 <= 255`.
- Judges: kernel fixtures (hashes equal the kernel's for ~3600 entries each), e2fsck / fsck.f2fs clean after writes, negative controls (flipped hash is reported; e2fsck/fsck.f2fs cannot see it), `verify_dirent_hashes` / `verify_dentry_hashes`.
- Not done: F2FS roll-forward recovery of such folders stays refused; ext4 `inline_data` + encryption stays refused; no kernel mount of an engine-written image yet.
