use super::*;
use ssh_key::{certificate::Builder, Algorithm, PrivateKey, PublicKey};
pub fn generate(root: &[u8], pq: bool) -> Result<Authority> {
    let key = PrivateKey::random(
        &mut rand10::rng(),
        if pq {
            Algorithm::MlDsa44Ed25519
        } else {
            Algorithm::Ed25519
        },
    )?;
    Authority::wrap(
        root,
        if pq { PQ } else { SSH },
        key.public_key().to_openssh()?,
        &key.to_bytes()?,
    )
}
impl Pki {
    pub fn sign(
        &self,
        root: &[u8],
        user: &str,
        public: &str,
        pq: bool,
        ttl: u64,
        command: Option<&str>,
    ) -> Result<(String, u64)> {
        ensure!(
            policy::login(user) && (1..=900).contains(&ttl),
            "invalid SSH request"
        );
        let ca = if pq {
            self.pq.as_ref().context("composite CA not enabled")?
        } else {
            &self.ssh
        };
        let signing = PrivateKey::from_bytes(&ca.open(root, if pq { PQ } else { SSH })?)?;
        ensure!(
            signing.public_key().to_openssh()? == ca.public
                && signing.algorithm()
                    == if pq {
                        Algorithm::MlDsa44Ed25519
                    } else {
                        Algorithm::Ed25519
                    },
            "SSH authority mismatch"
        );
        let public = PublicKey::from_openssh(public)?;
        ensure!(
            public.algorithm() == Algorithm::Ed25519,
            "Ed25519 leaf required"
        );
        let mut nonce = [0; 32];
        OsRng.try_fill_bytes(&mut nonce)?;
        let now = crate::audit::now();
        let serial = OsRng.next_u64().max(1);
        let mut b = Builder::new(nonce, public.key_data().clone(), now, now + ttl)?;
        b.key_id(format!("sable-{serial}"))?
            .serial(serial)?
            .valid_principal(user)?;
        if let Some(cmd) = command {
            let mut wire = (cmd.len() as u32).to_be_bytes().to_vec();
            wire.extend(cmd.as_bytes());
            b.critical_option_data("force-command", wire)?;
        }
        let cert = b.sign(&signing)?;
        Ok((cert.to_openssh()?, serial))
    }
}

/// A single-use private key held by the native CLI during the signing RPC.
pub struct AgentKey {
    raw: crate::Locked,
    public: String,
}
impl AgentKey {
    pub fn generate() -> Result<Self> {
        crate::no_core()?;
        let key = PrivateKey::random(&mut rand10::rng(), Algorithm::Ed25519)?;
        let mut raw = crate::Locked::new(64)?;
        let bytes = Zeroizing::new(key.key_data().ed25519().context("Ed25519")?.to_bytes());
        raw.copy_from_slice(&*bytes);
        Ok(Self {
            raw,
            public: key.public_key().to_openssh()?,
        })
    }
    pub fn public(&self) -> &str {
        &self.public
    }
    pub fn install(self, text: &str, user: &str, requested: u64, composite: bool) -> Result<()> {
        use std::{
            io::{Read, Write},
            os::unix::net::UnixStream,
            time::Duration,
        };
        let cert = ssh_key::Certificate::from_openssh(text)?;
        ensure!(
            cert.public_key() == PublicKey::from_openssh(&self.public)?.key_data(),
            "wrong leaf"
        );
        ensure!(
            cert.cert_type() == ssh_key::certificate::CertType::User
                && cert.valid_principals() == [user]
                && cert.signature_key().algorithm()
                    == if composite {
                        Algorithm::MlDsa44Ed25519
                    } else {
                        Algorithm::Ed25519
                    },
            "unexpected SSH certificate"
        );
        cert.verify_signature()?;
        let now = crate::audit::now();
        let ttl = cert.valid_before().saturating_sub(now);
        ensure!(
            (1..=requested.min(900)).contains(&ttl) && cert.valid_after() <= now,
            "invalid lifetime"
        );
        let mut agent =
            UnixStream::connect(std::env::var_os("SSH_AUTH_SOCK").context("missing SSH agent")?)?;
        agent.set_read_timeout(Some(Duration::from_secs(3)))?;
        agent.set_write_timeout(Some(Duration::from_secs(3)))?;
        let cert = cert.to_bytes()?;
        // SSH2_AGENTC_ADD_ID_CONSTRAINED and SSH_AGENT_CONSTRAIN_LIFETIME.
        let mut packet = crate::Locked::new(cert.len() + 256)?;
        let mut out = &mut packet[4..];
        out.write_all(&[25])?;
        for field in [
            b"ssh-ed25519-cert-v01@openssh.com".as_slice(),
            cert.as_slice(),
            &self.raw[32..],
            &self.raw[..],
            b"sable",
        ] {
            out.write_all(&(field.len() as u32).to_be_bytes())?;
            out.write_all(field)?;
        }
        out.write_all(&[1])?;
        out.write_all(&(ttl as u32).to_be_bytes())?;
        let spare = out.len();
        let n = packet.len() - spare;
        packet[..4].copy_from_slice(&((n - 4) as u32).to_be_bytes());
        agent.write_all(&packet[..n])?;
        let mut reply = [0; 5];
        agent.read_exact(&mut reply)?;
        ensure!(reply == [0, 0, 0, 1, 6], "agent refused certificate");
        Ok(())
    }
}
#[test]
fn composite_ca_signs_and_verifies() -> Result<()> {
    let root = [19; 32];
    let ca = Pki::init(&root, "example.internal", true)?;
    let key = AgentKey::generate()?;
    let (text, _) = ca.sign(&root, "deploy", key.public(), true, 15, Some("/bin/true"))?;
    let cert = ssh_key::Certificate::from_openssh(&text)?;
    assert_eq!(cert.signature_key().algorithm(), Algorithm::MlDsa44Ed25519);
    cert.verify_signature()?;
    assert!(ca.current.open(&root, SSH).is_err());
    Ok(())
}
