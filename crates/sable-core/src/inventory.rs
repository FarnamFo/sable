//! A disposable, signed cache. Verification never calls the unseal path.
use crate::{
    crypto::Locked,
    storage::{self, Stamp},
    vault::State,
};
use anyhow::{anyhow, ensure, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const NAME: &str = ".sable.inventory.json";
const MAX_BYTES: u64 = 32 * 1024;
const DOMAIN: &[u8] = b"sable/v2.1/key-inventory/v2\0";

// Empty is reserved for the root vault. Derive this from the trusted
// destination, never from the supplied snapshot.
fn profile(dir: &Path) -> Result<&str> {
    if dir.parent().and_then(Path::file_name) != Some(std::ffi::OsStr::new(".sable")) {
        return Ok("");
    }
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid profile")?;
    ensure!(
        (1..=48).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')),
        "invalid profile"
    );
    Ok(name)
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    profile: String,
    public_key: String,
    vault_blake3: String,
    keys: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    manifest: Manifest,
    signature: String,
}
impl Manifest {
    fn message(&self) -> Result<Vec<u8>> {
        let mut bytes = DOMAIN.to_vec();
        serde_json::to_writer(&mut bytes, self)?;
        Ok(bytes)
    }
}

pub struct Pending {
    tmp: NamedTempFile,
    path: PathBuf,
    previous: Option<Stamp>,
    candidate: Stamp,
    bytes: Vec<u8>,
    public_key: String,
}
impl Pending {
    pub fn prepare(dir: &Path, root: &[u8], state: &State, digest: blake3::Hash) -> Result<Self> {
        let path = dir.join(NAME);
        let previous = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                validate_file(&meta)?;
                Some(Stamp::new(&meta))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(err.into()),
        };
        let mut seed = Locked::new(32)?;
        hkdf::Hkdf::<sha2::Sha256>::new(None, root)
            .expand(b"sable/v2/inventory/ed25519", &mut seed)
            .map_err(|_| anyhow!("inventory key derivation failed"))?;
        let signing = SigningKey::from_bytes(seed[..].try_into()?);
        let public_key = hex::encode(signing.verifying_key().as_bytes());
        let manifest = Manifest {
            version: 2,
            profile: profile(dir)?.to_owned(),
            public_key: public_key.clone(),
            vault_blake3: digest.to_hex().to_string(),
            keys: state.secrets.keys().cloned().collect(),
        };
        let signature = hex::encode(signing.sign(&manifest.message()?).to_bytes());
        let mut bytes = serde_json::to_vec(&Inventory {
            manifest,
            signature,
        })?;
        bytes.push(b'\n');
        ensure!(bytes.len() as u64 <= MAX_BYTES, "inventory too large");
        // Until the vault commit succeeds, keep the signed bytes off disk.
        let tmp = tempfile::Builder::new()
            .prefix(".sable.inventory.")
            .tempfile_in(dir)?;
        let candidate = Stamp::new(&tmp.as_file().metadata()?);
        Ok(Self {
            tmp,
            path,
            previous,
            candidate,
            bytes,
            public_key,
        })
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            Stamp::read(&self.path)? == self.previous
                && Stamp::read(self.tmp.path())?.as_ref() == Some(&self.candidate),
            "inventory changed during operation"
        );
        Ok(())
    }
    pub fn publish(mut self) -> Result<String> {
        self.validate()?;
        self.tmp.write_all(&self.bytes)?;
        self.tmp.as_file().sync_all()?;
        self.candidate = Stamp::new(&self.tmp.as_file().metadata()?);
        self.validate()?;
        self.tmp.persist(&self.path).map_err(|err| err.error)?;
        File::open(self.path.parent().unwrap())?.sync_all()?;
        Ok(self.public_key)
    }
}

fn validate_file(meta: &fs::Metadata) -> Result<()> {
    ensure!(
        meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o022 == 0,
        "unsafe inventory file"
    );
    Ok(())
}

fn read_inventory(path: &Path, expected: Option<&str>) -> Result<(Inventory, Stamp)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .context("inventory unavailable. Run sable inventory on a trusted machine")?;
    let meta = file.metadata()?;
    validate_file(&meta)?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_BYTES, "inventory too large");
    if let Some(expected) = expected {
        ensure!(
            lower_hex(expected, 64) && expected == hex::encode(Sha256::digest(&bytes)),
            "inventory SHA-256 mismatch"
        );
    }
    let inventory: Inventory = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow!("invalid inventory format. Refresh using sable inventory"))?;
    // Serde also accepts arrays for structs. Require the exact wire format
    // produced by this writer, including the final LF.
    let mut canonical = serde_json::to_vec(&inventory)?;
    canonical.push(b'\n');
    ensure!(bytes == canonical, "noncanonical inventory");
    Ok((inventory, Stamp::new(&meta)))
}

pub fn check(
    dir: &Path,
    required: &[String],
    pin: Option<&str>,
    inventory_only: bool,
    allow_unpinned: bool,
    expected_sha256: Option<&str>,
) -> Result<Vec<String>> {
    ensure!(
        pin.is_some() || (allow_unpinned && !inventory_only && expected_sha256.is_none()),
        "a pinned inventory public key is required"
    );
    ensure!(
        !required.is_empty()
            && required.len() <= 128
            && required
                .iter()
                .all(|k| crate::valid_key(k) && !crate::share::looks_like_share(k.as_bytes()))
            && required
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == required.len(),
        "invalid required key list"
    );
    storage::directory(dir)?;
    let path = dir.join(NAME);
    let (inventory, stamp) = read_inventory(&path, expected_sha256)?;
    let m = &inventory.manifest;
    ensure!(
        m.version == 2
            && m.profile == profile(dir)?
            && lower_hex(&m.public_key, 64)
            && lower_hex(&m.vault_blake3, 64)
            && lower_hex(&inventory.signature, 128)
            && m.keys.len() <= 128
            && m.keys.iter().all(|k| crate::valid_key(k))
            && m.keys.windows(2).all(|pair| pair[0] < pair[1]),
        "invalid inventory schema"
    );
    if let Some(pin) = pin {
        ensure!(pin == m.public_key, "inventory public key mismatch");
    }
    let mut key = [0u8; 32];
    let mut sig = [0u8; 64];
    let mut digest = [0u8; 32];
    hex::decode_to_slice(&m.public_key, &mut key)?;
    hex::decode_to_slice(&inventory.signature, &mut sig)?;
    hex::decode_to_slice(&m.vault_blake3, &mut digest)?;
    VerifyingKey::from_bytes(&key)
        .map_err(|_| anyhow!("invalid inventory public key"))?
        .verify_strict(&m.message()?, &Signature::from_bytes(&sig))
        .map_err(|_| anyhow!("invalid inventory signature"))?;
    if !inventory_only {
        let vault = dir.join(".sable.vault");
        let file = storage::open(&vault, OpenOptions::new().read(true))
            .context("vault unavailable or unsafe")?;
        let before = Stamp::new(&file.metadata()?);
        let mut bytes = Vec::new();
        let limit = crate::vault::MAX_FILE;
        file.take(limit + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= limit
                && bytes.starts_with(b"SBL2")
                && blake3::hash(&bytes).as_bytes() == &digest
                && Stamp::read(&vault)? == Some(before),
            "vault does not match signed inventory"
        );
    }
    ensure!(
        Stamp::read(&path)? == Some(stamp),
        "inventory changed during check"
    );
    Ok(required
        .iter()
        .filter(|k| m.keys.binary_search(k).is_err())
        .cloned()
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_contains_no_signed_artifact_before_commit() -> Result<()> {
        let d = tempfile::tempdir()?;
        let state = State::default();
        let pending = Pending::prepare(d.path(), &[1; 32], &state, blake3::hash(b"test"))?;
        assert_eq!(pending.tmp.as_file().metadata()?.len(), 0);
        assert!(!d.path().join(NAME).exists());
        fs::write(d.path().join(NAME), b"other writer")?;
        assert!(pending.publish().is_err());
        assert_eq!(fs::read(d.path().join(NAME))?, b"other writer");
        Ok(())
    }

    #[test]
    fn replacement_of_temporary_inventory_aborts() -> Result<()> {
        let d = tempfile::tempdir()?;
        let pending =
            Pending::prepare(d.path(), &[2; 32], &State::default(), blake3::hash(b"test"))?;
        fs::write(pending.tmp.path(), b"modified")?;
        assert!(pending.publish().is_err());
        assert!(!d.path().join(NAME).exists());
        Ok(())
    }
}
