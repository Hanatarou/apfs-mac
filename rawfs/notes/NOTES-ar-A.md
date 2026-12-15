# NOTES ar-A: encryption, engine side

Status (updated as work proceeds): crypto, ext4 fscrypt, F2FS fscrypt and ZFS native encryption READ are done and tested. APFS encrypted volumes: see "APFS" (not implemented unless stated there). Nothing encrypted is writable.

## What reads

- Crypto module (no unsafe, no new crates): `src/crypto.rs` (AES-128/192/256, ECB, CBC, CBC-CTS (CS3), XTS, `Secret` wiped on drop, hex parsing) with `crypto_hash.rs` (SHA-1/256/512, HMAC, HKDF, PBKDF2), `crypto_aead.rs` (GCM, CCM, keystream helpers for ZFS), `crypto_wrap.rs` (RFC 3394).
- fscrypt v1 and v2 on ext4 and F2FS: file contents AES-256-XTS, names AES-256-CTS. Policies with IV_INO_LBLK_64 and IV_INO_LBLK_32 work. Key = raw hex (64 bytes). ext4 also accepts the `e4crypt add_key` passphrase (salt from the superblock, iterated SHA-512 as in e4crypt.c), verified against the real e4crypt fixture.
- Locked folders list as `<encrypted name XXXXXXXXXXXX>` (12 hex of SHA-256 of the ciphertext name); lookups by that placeholder resolve; reads return Unsupported. After unlock names and contents are plain.
- ZFS native encryption: aes-128/192/256 CCM and GCM; key = passphrase (PBKDF2-SHA1 with stored salt and pbkdf2iters) or raw/hex 32 bytes. Child datasets that inherit the key come with their encryption root. Snapshots decrypt with the dataset key. A locked root lists only its child datasets and `.zfs`.

## What is refused (Unsupported, documented)

- fscrypt modes other than XTS contents + CTS-256 names: ESSIV/CBC-128, CTS-128, Adiantum, HCTR2, SM4, DIRECT_KEY.
- The Google `fscrypt` tool passphrase flow (Argon2/protector files): not verifiable here; raw key only (plus e4crypt on ext4). F2FS: raw key only.
- Writing: ext4 with the encrypt feature still opens read-only only (`check_support` unchanged). F2FS writer refuses encrypted entries. ZFS: `why_not_writable` refuses any pool with an encrypted dataset. Reason: no kernel/zdb judge for encrypted writes was run.
- ZFS: big-endian pools; dnode block MAC not verified (bonus regions decrypted, MAC skipped); objset/indirect blocks are authenticated by checksum only.
- Wrong secret: `FsError::WriteRefused`, nothing changes, no panic. Secrets are never logged and wiped on drop.

## Shared-file hunks

- `src/lib.rs`: `pub mod crypto; pub mod fs_crypt;`
- `src/fs_core.rs`: `FileSystem` trait gains default `locked()` and `unlock(&mut self, part, secret)`; `SecretKind` and `LockedPart` types now live here.
- `src/fs_engine.rs`: `Engine::locked/unlock` delegate to the trait; types re-exported (`pub use crate::fs_core::{LockedPart, SecretKind}`).
- `src/fs_ext4.rs`: `#[path] mod crypt`, field `crypt: fs_crypt::State`, trait forwarding.
- `src/fs_ext4_dir.rs`: `list_dir_ino` -> `list_encrypted_dir` for encrypted dirs.
- `src/fs_ext4_file.rs`: `read_inode_range` -> `read_encrypted_range`; `read_symlink` -> `read_encrypted_symlink`.
- `src/fs_f2fs.rs`: `#[path] mod crypt_`, `crypt` field, `resolve` -> `view_resolve`, `inode_at` through `resolve`, `read_inode_range` -> `read_encrypted_range`, `Vol::dir_entries` split into checked and `dir_entries_raw`, `list` uses `view_entries`, trait forwarding.
- `src/fs_zfs.rs`: `pub mod crypt`, `Dataset.keyobj/key`, `load_datasets` reads the key object, `zfs_locked/zfs_unlock` (part id `zfs:<dataset>`), `why_not_writable` refuses encrypted pools.
- `src/fs_zfs_pool.rs`: `Bp::decode` for encrypted blocks, `checksum_ok` for protected blocks, `read_block_k(bp, zkey)`.
- `src/fs_zfs_dmu.rs`: `Dnode.key`, `Objset::read_k`, `find_bp`/`read_level0` via `read_block_k`.
- `src/fs_zfs_zpl.rs`: spill read via `read_block_k`.
- `tests/all/main.rs`: `mod crypt_common; crypt_ext4; crypt_f2fs; crypt_zfs; crypto_kat;`.

New files: `src/crypto*.rs`, `src/fs_crypt.rs`, `src/fs_ext4_crypt.rs`, `src/fs_f2fs_crypt.rs`, `src/fs_zfs_crypt.rs`, `tests/all/crypt_*.rs`, `tests/all/crypto_kat.rs`, `tools/make_crypt_*`.

## Plumbing notes for the dialog author

- `Engine::locked()` returns `LockedPart {id, label, accepts}`; ids: `fscrypt:v1:<hex descriptor>`, `fscrypt:v2:<hex key id>`, `zfs:<dataset>`. `unlock(id, secret)`: raw key = hex string; passphrase = text.
- Secondary handles (preview/re-open) need the secrets supplied again.

## Dialog strings

- pt: "Pasta criptografada. Informe a chave (hexadecimal) ou a senha." / "Chave incorreta; nada foi alterado." / "Conteudo criptografado: somente leitura."
- en: "Encrypted folder. Enter the key (hex) or the passphrase." / "Wrong key; nothing was changed." / "Encrypted content: read-only."

## Test evidence

All with `RAWFS_SKIP_RESOURCES=1 CARGO_BUILD_JOBS=1 cargo test --test all <filter>`:
- crypto_kat: 8 passed (AES FIPS-197, XTS IEEE 1619, CTS, GCM, CCM, HMAC, HKDF, PBKDF2, RFC 3394 vectors).
- crypt_ext4: 6 passed (v1/v2 4k, 1k blocks, iv_ino_lblk, e4crypt passphrase, refuses write open, fuzzed headers never panic). Fixtures made by the real kernel + e4crypt/fscryptctl-style ioctls in the Linux VM (`tools/make_crypt_*`).
- crypt_f2fs: 2 passed (v1+v2, iv_ino_lblk), kernel-made images.
- crypt_zfs: 3 passed (locked then unlocked byte-for-byte against manifests from the real OpenZFS pool: passphrase, hex, raw, aes-192-gcm, child inheriting, snapshot, wrong secrets -> WriteRefused; never writes; fuzzed pools never panic).
- Regression: f2fs_kernel 6 passed, zfs_ 27 passed (2 ignored, pre-existing), apfs_ 25 passed, crypt_ext4 included in ext4 filter.
- `cargo fmt --check` clean; `cargo clippy --all-targets` has no warnings in my files (remaining warnings are pre-existing); `RAWFS_SKIP_RESOURCES=1 cargo check --all-targets --target x86_64-pc-windows-gnu` finishes (without the env var the build script needs windres, absent here).
- Judges: the encrypted fixtures themselves (kernel fscrypt, e4crypt, OpenZFS `zfs create -o encryption`) are the independent judge for reads. No write judge was run because nothing encrypted is writable.

## APFS

Not implemented: encrypted APFS volumes stay Unsupported (existing `apfs_reports_encryption_as_unsupported` unchanged and passing). Reason: no independent judge (apfs-fuse not built, dissect.apfs unavailable) within the time; the keybag/KEK/VEK design (container keybag AES-XTS with uuid tweak, PBKDF2-SHA256 KEK, RFC 3394 unwrap, per-block XTS) is researched but unverified, so it was not shipped. All needed primitives (XTS, PBKDF2, HMAC, key wrap) exist in `crypto*.rs`. Fixture for follow-up: `fixtures/apfs-mac/encrypted.bin`, password "password".

