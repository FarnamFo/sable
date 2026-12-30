pub mod ssh;
pub mod x509;
use crate::{policy, Locked};
use anyhow::{ensure, Context, Result};
use chacha20poly1305::{aead::AeadInPlace, KeyInit, XChaCha20Poly1305};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
pub fn derive(root: &[u8], label: &[u8]) -> Result<Locked> {
    let mut key = Locked::new(32)?;
    hkdf::Hkdf::<sha2::Sha256>::new(None, root)
        .expand(label, &mut key)
        .map_err(|_| anyhow::anyhow!("key derivation"))?;
    Ok(key)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub public: String,
    #[serde(with = "serde_bytes")]
    wrapped: Vec<u8>,
}
impl Authority {
    pub fn wrap(root: &[u8], label: &[u8], public: String, raw: &[u8]) -> Result<Self> {
        let key = derive(root, label)?;
        let mut buf = Locked::new(24 + raw.len() + 16)?;
        OsRng.try_fill_bytes(&mut buf[..24])?;
        let (nonce, rest) = buf.split_at_mut(24);
        let (data, tag) = rest.split_at_mut(raw.len());
        data.copy_from_slice(raw);
        tag.copy_from_slice(
            &XChaCha20Poly1305::new_from_slice(&key)?
                .encrypt_in_place_detached((&*nonce).into(), public.as_bytes(), data)
                .map_err(|_| anyhow::anyhow!("wrap failed"))?,
        );
        Ok(Self {
            public,
            wrapped: buf.to_vec(),
        })
    }
    pub fn open(&self, root: &[u8], label: &[u8]) -> Result<Locked> {
        let key = derive(root, label)?;
        let bytes = &self.wrapped;
        ensure!(bytes.len() > 40, "invalid CA");
        let end = bytes.len() - 16;
        let mut data = Locked::new(end - 24)?;
        data.copy_from_slice(&bytes[24..end]);
        XChaCha20Poly1305::new_from_slice(&key)?
            .decrypt_in_place_detached(
                (&bytes[..24]).into(),
                self.public.as_bytes(),
                &mut data,
                (&bytes[end..]).into(),
            )
            .map_err(|_| anyhow::anyhow!("invalid CA key"))?;
        Ok(data)
    }
    fn rewrap(&mut self, old: &[u8], new: &[u8], label: &[u8]) -> Result<()> {
        *self = Self::wrap(new, label, self.public.clone(), &self.open(old, label)?)?;
        Ok(())
    }
}
const X: &[u8] = b"sable-ca-x509-v4";
const SSH: &[u8] = b"sable-ca-ssh-v4";
const PQ: &[u8] = b"sable-ca-ssh-composite-v4";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pki {
    pub domain: String,
    pub current: Authority,
    pub next: Option<Authority>,
    pub previous: Option<String>,
    pub ssh: Authority,
    pub pq: Option<Authority>,
}
impl Pki {
    pub fn init(root: &[u8], domain: &str, pq: bool) -> Result<Self> {
        ensure!(policy::domain(domain), "invalid trust domain");
        Ok(Self {
            domain: domain.into(),
            current: x509::generate(root, domain)?,
            next: None,
            previous: None,
            ssh: ssh::generate(root, false)?,
            pq: if pq {
                Some(ssh::generate(root, true)?)
            } else {
                None
            },
        })
    }
    pub fn rotate(&mut self, root: &[u8], step: &str) -> Result<()> {
        match step {
            "stage" if self.next.is_none() && self.previous.is_none() => {
                self.next = Some(x509::generate(root, &self.domain)?)
            }
            "promote" => {
                let next = self.next.take().context("stage first")?;
                self.previous = Some(std::mem::replace(&mut self.current, next).public)
            }
            "retire" if self.previous.is_some() => self.previous = None,
            _ => anyhow::bail!("invalid rotation step"),
        }
        Ok(())
    }
    pub fn bundle(&self) -> String {
        format!(
            "{}{}{}",
            self.current.public,
            self.next.as_ref().map_or("", |n| n.public.as_str()),
            self.previous.as_deref().unwrap_or("")
        )
    }
    pub fn rewrap(&mut self, old: &[u8], new: &[u8]) -> Result<()> {
        self.current.rewrap(old, new, X)?;
        if let Some(next) = &mut self.next {
            next.rewrap(old, new, X)?;
        }
        self.ssh.rewrap(old, new, SSH)?;
        if let Some(pq) = &mut self.pq {
            pq.rewrap(old, new, PQ)?;
        }
        Ok(())
    }
    pub fn publish(&self, dir: &std::path::Path) -> Result<()> {
        use std::io::Write;
        let mut keys = format!("{}\n", self.ssh.public);
        if let Some(pq) = &self.pq {
            keys.push_str(&pq.public);
            keys.push('\n');
        }
        for (name, bytes) in [("ssh_ca.pub", keys), ("ca.pem", self.bundle())] {
            let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
            tmp.write_all(bytes.as_bytes())?;
            tmp.as_file().sync_all()?;
            tmp.persist(dir.join(name))?;
        }
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    }
}

#[test]
fn rejects_misbound_authorities_and_reserved_identities() -> Result<()> {
    let root = [42; 32];
    let mut ca = Pki::init(&root, "test.internal", false)?;
    let id = "spiffe://test.internal/worker";
    assert!(ca
        .issue(&root, "spiffe://test.internal/sabled", 30, false)
        .is_err());
    assert!(ca.issue(&root, id, 30, true).is_err());
    assert!(ca.current.open(&[41; 32], X).is_err());
    let raw = ca.current.open(&root, X)?;
    ca.current.public.push(' ');
    assert!(ca.current.open(&root, X).is_err());
    ca.current = Authority::wrap(&root, X, x509::generate(&root, &ca.domain)?.public, &raw)?;
    assert!(ca.issue(&root, id, 30, false).is_err());
    let raw = ca.ssh.open(&root, SSH)?;
    ca.ssh = Authority::wrap(&root, SSH, ssh::generate(&root, false)?.public, &raw)?;
    let leaf = ssh::AgentKey::generate()?;
    assert!(ca
        .sign(&root, "deploy", leaf.public(), false, 30, None)
        .is_err());
    ca.ssh.wrapped[25] ^= 1;
    assert!(ca.ssh.open(&root, SSH).is_err());
    Ok(())
}
