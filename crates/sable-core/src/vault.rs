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
pub struct Secret<'a> {
    #[serde(borrow, with = "serde_bytes")]
    pub value: &'a [u8],
    pub created_at: u64,
    pub version: u64,
}
#[derive(Default, Serialize, Deserialize)]
pub struct State<'a> {
    #[serde(borrow)]
    pub secrets: BTreeMap<String, Secret<'a>>,
    pub tip: String,
    pub count: u64,
}

pub struct Vault {
    header: [u8; 58],
    pub keys: Locked,
    pub plain: Locked,
}
impl Vault {
    pub fn new(pass: &[u8]) -> Result<Self> {
        let mut header = [0; 58];
        header[..18].copy_from_slice(PREFIX);
        OsRng.try_fill_bytes(&mut header[18..34])?;
        Ok(Self {
            header,
            keys: derive(pass, &header[18..34])?,
            plain: Locked::new(1)?,
        })
    }
    pub fn open(path: &Path, pass: &[u8]) -> Result<Self> {
        let mut file = crate::storage::open(path, OpenOptions::new().read(true))?;
        let len = usize::try_from(file.metadata()?.len())?;
        ensure!((75..=MAX + 74).contains(&len), "invalid vault size");
        let mut header = [0; 58];
        file.read_exact(&mut header)?;
        ensure!(
            &header[..18] == PREFIX,
            "unsupported vault header or KDF parameters"
        );
        let keys = derive(pass, &header[18..34])?;
        let mut plain = Locked::new(len - 74)?;
        file.read_exact(&mut plain)?;
        let mut tag = [0; 16];
        file.read_exact(&mut tag)?;
        XChaCha20Poly1305::new((&keys[..32]).into())
            .decrypt_in_place_detached((&header[34..]).into(), &header, &mut plain, (&tag).into())
            .map_err(|_| anyhow!("vault authentication failed"))?;
        Ok(Self {
            header,
            keys,
            plain,
        })
    }
    pub fn save(
        &self,
        path: &Path,
        state: &State,
        commit_log: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut header = self.header;
        OsRng.try_fill_bytes(&mut header[34..])?;
        let mut buf = Locked::new(MAX)?;
        let mut out = &mut buf[..];
        cbor4ii::serde::to_writer(&mut out, state)
            .map_err(|_| anyhow!("vault capacity exceeded"))?;
        let size = MAX - out.len();
        let tag = XChaCha20Poly1305::new((&self.keys[..32]).into())
            .encrypt_in_place_detached((&header[34..]).into(), &header, &mut buf[..size])
            .map_err(|_| anyhow!("encryption failed"))?;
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
            // Persist the recovery candidate before the first audit byte.
            File::open(path.parent().unwrap())?.sync_all()?;
            committing = true;
            commit_log()?;
            fs::rename(&tmp, path)?;
            File::open(path.parent().unwrap())?.sync_all()?;
            Ok(())
        })();
        if result.is_err() && !committing {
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
    let loaded = Vault::open(&p, b"demo")?;
    let decoded: State = cbor4ii::serde::from_slice(&loaded.plain)?;
    assert_eq!(decoded.secrets["KEY"].value, b"private");
    let mut data = fs::read(&p)?;
    data[58] ^= 1;
    fs::write(&p, data)?;
    assert!(Vault::open(&p, b"demo").is_err());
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
    assert_ne!(&before[34..58], &fs::read(&temp)?[34..58]);
    let candidate = Vault::open(&temp, b"test")?;
    let decoded: State = cbor4ii::serde::from_slice(&candidate.plain)?;
    assert_eq!(decoded.count, 1);
    Ok(())
}
