use crate::crypto::*;
use anyhow::{anyhow, ensure, Result};
use chacha20poly1305::{AeadInPlace, KeyInit, XChaCha20Poly1305};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const PREFIX: &[u8] = b"SBL1\x01\0\0\0\x01\0\x03\0\0\0\x01\0\0\0";
const MAX: usize = 256 * 1024;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secret<'a> {
    #[serde(borrow, with = "serde_bytes")]
    pub value: &'a [u8],
    pub created_at: u64,
    pub version: u64,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State<'a> {
    #[serde(default, borrow, skip_serializing_if = "Option::is_none")]
    pub legacy: Option<Legacy<'a>>,
    // Inclusive last line authenticated by each retired key, in ascending order.
    #[serde(default, borrow, skip_serializing_if = "Vec::is_empty")]
    pub retired: Vec<Legacy<'a>>,
    #[serde(borrow)]
    pub secrets: BTreeMap<String, Secret<'a>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pki: Option<crate::pki::Pki>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replay: Vec<crate::oidc::Replay>,
    pub tip: String,
    pub count: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Legacy<'a> {
    pub count: u64,
    #[serde(borrow, with = "serde_bytes")]
    pub key: &'a [u8],
}
impl<'a> State<'a> {
    pub fn decode(plain: &'a [u8], v1: bool) -> Result<Self> {
        let state: Self =
            cbor4ii::serde::from_slice(plain).map_err(|_| anyhow!("invalid vault payload"))?;
        ensure!(
            state.count > 0 && state.count < u64::MAX && state.tip.len() == 64,
            "invalid audit checkpoint"
        );
        ensure!(
            state.secrets.len() <= 128
                && state.secrets.values().map(|s| s.value.len()).sum::<usize>() <= 96 * 1024,
            "invalid profile capacity"
        );
        for (key, item) in &state.secrets {
            ensure!(
                crate::valid_key(key)
                    && (1..=4096).contains(&item.value.len())
                    && !item.value.contains(&0)
                    && (1..u64::MAX).contains(&item.version),
                "invalid secret record"
            );
        }
        let mut end = 0;
        for old in state.legacy.iter().chain(&state.retired) {
            ensure!(
                !v1 && old.key.len() == 32 && end < old.count && old.count < state.count,
                "invalid historical audit boundary"
            );
            end = old.count;
        }
        if v1 {
            // The SBL1 writer emitted deterministic, sorted CBOR. Refuse
            // ambiguous inputs (duplicate keys, trailing data, v2 fields).
            let mut encoded = Locked::new(plain.len())?;
            let mut out = &mut encoded[..];
            cbor4ii::serde::to_writer(&mut out, &state)
                .map_err(|_| anyhow!("unsupported SBL1 payload"))?;
            ensure!(
                out.is_empty() && encoded[..] == *plain,
                "noncanonical SBL1 payload"
            );
        }
        Ok(state)
    }
}
use crate::{
    shamir::{split_secret, Quorum},
    share,
};
const META: usize = 41;
const WRAP: usize = 65;
const TAG: usize = 97;
const SLOT: usize = 113;
const HEADER: usize = 137;
pub(crate) const MAX_FILE: u64 = (HEADER + MAX + 16) as u64;
fn digest(header: &[u8], ciphertext: &[u8], tag: &[u8]) -> blake3::Hash {
    blake3::Hasher::new()
        .update(header)
        .update(ciphertext)
        .update(tag)
        .finalize()
}
type Header = [u8; HEADER];
pub struct VaultRootKey(pub(crate) Locked);
struct KeyEncryptionKey(Locked);
pub struct Vault {
    header: Header,
    file_digest: Option<blake3::Hash>,
    pub(crate) root: Option<VaultRootKey>,
    pub keys: Locked,
    pub plain: Locked,
    pub quorum: Option<Quorum>,
    pub indices: Vec<u8>,
    issued: Option<Locked>,
}
fn random_key() -> Result<Locked> {
    let mut key = Locked::new(32)?;
    OsRng.try_fill_bytes(&mut key)?;
    Ok(key)
}
fn policy(h: &Header) -> Result<Option<Quorum>> {
    match h[12] {
        0 => {
            ensure!(h[13..25] == PREFIX[6..18], "unsupported KDF parameters");
            Ok(None)
        }
        1 => {
            ensure!(h[15..META].iter().all(|b| *b == 0), "invalid slot metadata");
            Ok(Some(Quorum::new(h[13] as usize, h[14] as usize)?))
        }
        _ => Err(anyhow!("unknown unseal mode")),
    }
}
fn unwrap_root(h: &Header, kek: &KeyEncryptionKey) -> Result<VaultRootKey> {
    let mut root = Locked::new(32)?;
    root.copy_from_slice(&h[WRAP..TAG]);
    XChaCha20Poly1305::new((&kek.0[..]).into())
        .decrypt_in_place_detached(
            (&h[META..WRAP]).into(),
            &h[..WRAP],
            &mut root,
            (&h[TAG..SLOT]).into(),
        )
        .map_err(|_| anyhow!("vault authentication failed"))?;
    Ok(VaultRootKey(root))
}
impl Vault {
    pub fn new(pass: &[u8]) -> Result<Self> {
        Self::create(None, pass, None)
    }
    pub fn create(q: Option<Quorum>, pass: &[u8], previous: Option<&Self>) -> Result<Self> {
        let mut header = [0; HEADER];
        header[..4].copy_from_slice(b"SBL2");
        let root = if let Some(v) = previous {
            header[4..12].copy_from_slice(&v.header[4..12]);
            let mut r = Locked::new(32)?;
            r.copy_from_slice(&v.root.as_ref().ok_or_else(|| anyhow!("migrate first"))?.0);
            VaultRootKey(r)
        } else {
            OsRng.try_fill_bytes(&mut header[4..12])?;
            VaultRootKey(random_key()?)
        };
        let (kek, issued) = if let Some(q) = q {
            header[12..15].copy_from_slice(&[1, q.k, q.n]);
            let key = KeyEncryptionKey(random_key()?);
            let shares = split_secret(key.0[..].try_into()?, q)?;
            (key, Some(shares))
        } else {
            ensure!(!pass.is_empty(), "empty passphrase");
            header[13..25].copy_from_slice(&PREFIX[6..18]);
            OsRng.try_fill_bytes(&mut header[25..META])?;
            (KeyEncryptionKey(argon(pass, &header[25..META])?), None)
        };
        OsRng.try_fill_bytes(&mut header[META..WRAP])?;
        // Never place the plaintext root in the public header.
        let mut wrapped = Locked::new(32)?;
        wrapped.copy_from_slice(&root.0);
        let tag = XChaCha20Poly1305::new((&kek.0[..]).into())
            .encrypt_in_place_detached((&header[META..WRAP]).into(), &header[..WRAP], &mut wrapped)
            .map_err(|_| anyhow!("key wrap failed"))?;
        header[WRAP..TAG].copy_from_slice(&wrapped);
        header[TAG..SLOT].copy_from_slice(&tag);
        Ok(Self {
            keys: subkeys(&root.0)?,
            root: Some(root),
            header,
            file_digest: None,
            plain: Locked::new(1)?,
            quorum: q,
            issued,
            indices: vec![],
        })
    }
    pub fn open(path: &Path, provided: Option<&[u8]>, migrate: bool) -> Result<Self> {
        Self::unlock(path, provided, migrate, None)
    }
    pub fn prompt_credentials(path: &Path) -> Result<(Locked, usize)> {
        let mut file = crate::storage::open(path, OpenOptions::new().read(true))?;
        let mut header = [0; HEADER];
        file.read_exact(&mut header)?;
        ensure!(&header[..4] == b"SBL2", "SBL2 required");
        let Some(q) = policy(&header)? else {
            return crate::input("Master passphrase");
        };
        let mut buf = Locked::new(q.k as usize * 76)?;
        let mut seen = Vec::new();
        let mut row = Locked::new(32)?;
        for line in buf.chunks_exact_mut(76) {
            let (value, n) = crate::input(&format!("Share {} of {}", seen.len() + 1, q.k))?;
            seen.push(share::decode(
                &value[..n],
                &header[4..12],
                q,
                &seen,
                &mut row,
            )?);
            line.copy_from_slice(&value[..n]);
        }
        let len = buf.len();
        Ok((buf, len))
    }
    pub fn slot(&self) -> &[u8] {
        &self.header[..SLOT]
    }
    pub fn unlock(
        path: &Path,
        provided: Option<&[u8]>,
        migrate: bool,
        cached: Option<(&[u8], &[u8])>,
    ) -> Result<Self> {
        let file = crate::storage::open(path, OpenOptions::new().read(true))?;
        let len = usize::try_from(file.metadata()?.len())?;
        Self::read_from(file, len, provided, migrate, cached)
    }
    pub(crate) fn read_from(
        mut file: impl Read,
        len: usize,
        provided: Option<&[u8]>,
        migrate: bool,
        cached: Option<(&[u8], &[u8])>,
    ) -> Result<Self> {
        let mut header = [0; HEADER];
        file.read_exact(&mut header[..4])?;
        let legacy = &header[..4] == b"SBL1";
        ensure!(legacy || &header[..4] == b"SBL2", "unknown vault format");
        ensure!(!legacy || migrate, "SBL1 vault requires sable migrate");
        ensure!(legacy || !migrate, "vault already uses SBL2");
        let size = if legacy { 58 } else { HEADER };
        ensure!(
            (size + 17..=MAX + size + 16).contains(&len),
            "invalid vault size"
        );
        file.read_exact(&mut header[4..size])?;
        let quorum = if legacy {
            ensure!(&header[..18] == PREFIX, "unsupported SBL1 header");
            None
        } else {
            policy(&header)?
        };
        let mut indices = vec![];
        let (root, keys) = if let Some((slot, key)) = cached {
            ensure!(!legacy && slot == &header[..SLOT], "vault slot changed");
            let mut locked = Locked::new(32)?;
            locked.copy_from_slice(key);
            (Some(VaultRootKey(locked)), subkeys(key)?)
        } else if let Some(q) = quorum {
            let (key, xs) = share::collect(&header[4..12], q, provided)?;
            indices = xs;
            let r = unwrap_root(&header, &KeyEncryptionKey(key))?;
            let keys = subkeys(&r.0)?;
            (Some(r), keys)
        } else {
            let input;
            let pass = match provided {
                Some(p) => p,
                None => {
                    input = crate::input("Master passphrase")?;
                    &input.0[..input.1]
                }
            };
            if legacy {
                (None, derive(pass, &header[18..34])?)
            } else {
                let r = unwrap_root(&header, &KeyEncryptionKey(argon(pass, &header[25..META])?))?;
                let keys = subkeys(&r.0)?;
                (Some(r), keys)
            }
        };
        let mut plain = Locked::new(len - size - 16)?;
        file.read_exact(&mut plain)?;
        let mut tag = [0; 16];
        file.read_exact(&mut tag)?;
        let file_digest = Some(digest(&header[..size], &plain, &tag));
        XChaCha20Poly1305::new((&keys[..32]).into())
            .decrypt_in_place_detached(
                (&header[size - 24..size]).into(),
                &header[..size],
                &mut plain,
                (&tag).into(),
            )
            .map_err(|_| anyhow!("vault authentication failed"))?;
        Ok(Self {
            header,
            file_digest,
            root,
            keys,
            plain,
            quorum,
            indices,
            issued: None,
        })
    }
    pub fn refresh_inventory(&self, dir: &Path, state: &State) -> Result<String> {
        crate::inventory::Pending::prepare(
            dir,
            &self
                .root
                .as_ref()
                .ok_or_else(|| anyhow!("migrate first"))?
                .0,
            state,
            self.file_digest
                .ok_or_else(|| anyhow!("missing vault digest"))?,
        )?
        .publish()
    }
    pub fn save(
        &self,
        path: &Path,
        state: &State,
        commit_log: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut header = self.header;
        OsRng.try_fill_bytes(&mut header[SLOT..])?;
        let mut buf = Locked::new(MAX)?;
        let mut out = &mut buf[..];
        cbor4ii::serde::to_writer(&mut out, state)
            .map_err(|_| anyhow!("vault capacity exceeded"))?;
        let size = MAX - out.len();
        let tag = XChaCha20Poly1305::new((&self.keys[..32]).into())
            .encrypt_in_place_detached((&header[SLOT..]).into(), &header, &mut buf[..size])
            .map_err(|_| anyhow!("encryption failed"))?;
        let inventory = crate::inventory::Pending::prepare(
            path.parent().unwrap(),
            &self
                .root
                .as_ref()
                .ok_or_else(|| anyhow!("migrate first"))?
                .0,
            state,
            digest(&header, &buf[..size], &tag),
        )?;
        let tmp = path.with_extension("vault.tmp");
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        let mut committing = false;
        let result = (|| -> Result<()> {
            f.write_all(&header)?;
            f.write_all(&buf[..size])?;
            f.write_all(&tag)?;
            f.sync_all()?;
            let candidate = crate::storage::Stamp::new(&f.metadata()?);
            // Persist the recovery candidate before the first audit byte.
            File::open(path.parent().unwrap())?.sync_all()?;
            // A closed output pipe must not strand the caller without a quorum.
            if let (Some(q), Some(rows)) = (self.quorum, &self.issued) {
                share::emit(&header[4..12], q, rows)?;
            }
            ensure!(
                crate::storage::Stamp::read(&tmp)?.as_ref() == Some(&candidate),
                "temporary vault changed during share handoff"
            );
            inventory.validate()?;
            committing = true;
            commit_log()?;
            fs::rename(&tmp, path)?;
            File::open(path.parent().unwrap())?.sync_all()?;
            inventory.publish().map_err(|_| {
                anyhow!("vault committed but inventory publish failed. Run sable inventory")
            })?;
            Ok(())
        })();
        if result.is_err() && !committing && f.metadata().is_ok_and(|meta|
            matches!(crate::storage::Stamp::read(&tmp),Ok(Some(stamp)) if stamp==crate::storage::Stamp::new(&meta))) {
            let _ = fs::remove_file(tmp);
        }
        result
    }
}
#[test]
fn authenticated_roundtrip() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path().join(".sable.vault");
    let v = Vault::new(b"demo")?;
    let mut s = State::default();
    s.secrets.insert(
        "KEY".into(),
        Secret {
            value: b"private",
            created_at: 1,
            version: 1,
        },
    );
    v.save(&p, &s, || Ok(()))?;
    let loaded = Vault::open(&p, Some(b"demo"), false)?;
    let decoded: State = cbor4ii::serde::from_slice(&loaded.plain)?;
    assert_eq!(decoded.secrets["KEY"].value, b"private");
    let mut data = fs::read(&p)?;
    data[58] ^= 1;
    fs::write(&p, data)?;
    assert!(Vault::open(&p, Some(b"demo"), false).is_err());
    Ok(())
}

#[test]
fn failed_commit_preserves_encrypted_recovery_candidate() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join(".sable.vault");
    let vault = Vault::new(b"test")?;
    let mut state = State::default();
    vault.save(&path, &state, || Ok(()))?;
    let before = fs::read(&path)?;
    state.count = 1;
    assert!(vault
        .save(&path, &state, || Err(anyhow!("simulated audit failure")))
        .is_err());
    assert_eq!(fs::read(&path)?, before);
    let temp = path.with_extension("vault.tmp");
    assert_ne!(&before[SLOT..HEADER], &fs::read(&temp)?[SLOT..HEADER]);
    let candidate = Vault::open(&temp, Some(b"test"), false)?;
    let decoded: State = cbor4ii::serde::from_slice(&candidate.plain)?;
    assert_eq!(decoded.count, 1);
    Ok(())
}

#[test]
fn rotation_keeps_root_and_rejects_retired_quorums() -> Result<()> {
    use crate::shamir::combine_shares;
    let q = Quorum::new(2, 3)?;
    let first = Vault::create(Some(q), &[], None)?;
    let rotated = Vault::create(Some(q), &[], Some(&first))?;
    assert_eq!(first.keys[..], rotated.keys[..]);
    for v in [&first, &rotated] {
        let rows = v.issued.as_ref().unwrap();
        for (a, b) in [(1u8, 2u8), (1, 3), (2, 3)] {
            let row = |i: u8| &rows[(i as usize - 1) * 32..][..32];
            let unseal = |xs: &[u8], data: &[u8]| -> Result<VaultRootKey> {
                unwrap_root(
                    &rotated.header,
                    &KeyEncryptionKey(combine_shares(q, xs, data)?),
                )
            };
            assert!(unseal(&[a], row(a)).is_err());
            let mut pair = Locked::new(64)?;
            pair[..32].copy_from_slice(row(a));
            pair[32..].copy_from_slice(row(b));
            let root = unseal(&[a, b], &pair);
            if std::ptr::eq(v, &first) {
                assert!(root.is_err());
            } else {
                assert_eq!(root?.0[..], first.root.as_ref().unwrap().0[..]);
            }
        }
    }
    Ok(())
}

#[test]
fn migration_requires_an_unambiguous_v1_state() {
    let mut state = State {
        count: 2,
        tip: "a".repeat(64),
        ..Default::default()
    };
    let encode = |s: &State| cbor4ii::serde::to_vec(Vec::new(), s).unwrap();
    let mut bytes = encode(&state);
    assert!(State::decode(&bytes, true).is_ok());
    bytes.push(0);
    assert!(State::decode(&bytes, true).is_err());
    state.legacy = Some(Legacy {
        count: 1,
        key: &[7; 32],
    });
    assert!(State::decode(&encode(&state), true).is_err());
    assert!(State::decode(&encode(&state), false).is_ok());
    for (count, len) in [(0, 32), (2, 32), (3, 32), (1, 31)] {
        state.legacy = Some(Legacy {
            count,
            key: &[7; 32][..len],
        });
        assert!(State::decode(&encode(&state), false).is_err());
    }
    state.legacy = None;
    state.retired = vec![
        Legacy {
            count: 1,
            key: &[1; 32],
        },
        Legacy {
            count: 1,
            key: &[2; 32],
        },
    ];
    assert!(State::decode(&encode(&state), false).is_err());
}

#[test]
fn fresh_root_has_independent_keys() -> Result<()> {
    let q = Quorum::new(2, 3)?;
    let a = Vault::create(Some(q), &[], None)?;
    let b = Vault::create(Some(q), &[], None)?;
    assert!(a.header[4..12] != b.header[4..12]);
    assert!(a.root.as_ref().unwrap().0[..] != b.root.as_ref().unwrap().0[..]);
    assert!(a.keys[..32] != b.keys[..32]);
    assert!(a.keys[32..] != b.keys[32..]);
    Ok(())
}
