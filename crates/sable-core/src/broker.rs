//! The daemon actor serializes all journal transitions for one unlocked profile.
use crate::{
    audit,
    peer::Peer,
    providers,
    rpc::{Frame, Reply, Request},
    storage, Locked, Secret, State, Vault,
};
use anyhow::{ensure, Context, Result};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::time::{timeout, Instant};
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
const IO: Duration = Duration::from_secs(4);
#[derive(Clone, Serialize, Deserialize)]
pub struct Lease {
    pub id: String,
    pub provider: String,
    pub role: String,
    pub target_db: String,
    pub username: String,
    pub holder_pid: i32,
    pub issued_at: u64,
    pub expires_at: u64,
    #[serde(skip)]
    deadline: Option<Instant>,
    #[serde(skip)]
    holder: Option<Peer>,
}
#[derive(Serialize, Deserialize)]
pub struct Trace {
    peer_pid: i32,
    pub(crate) lease_id: Option<String>,
    role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decision: Option<DecisionLog>,
}
pub fn reserved(k: &str) -> bool {
    k.starts_with("SABLE_")
}
pub fn guard(root: &Path, exclusive: bool) -> Result<File> {
    let f = File::open(root)?;
    if exclusive {
        fs2::FileExt::try_lock_exclusive(&f)
    } else {
        fs2::FileExt::try_lock_shared(&f)
    }
    .context("vault in use, seal sabled before editing")?;
    Ok(f)
}
pub struct Broker {
    dir: PathBuf,
    _guard: File,
    slot: Vec<u8>,
    // Profile edits are excluded while unlocked. Keep only the authenticated
    // ciphertext so storage failures cannot disable provider-side revocation.
    cleanup_snapshot: Vec<u8>,
    root: Locked,
    leases: Vec<Lease>,
    vault_stamp: Option<storage::Stamp>,
    journal_stamp: Option<storage::Stamp>,
    cache: crate::oidc::Cache,
    sessions: std::collections::BTreeMap<String, (crate::policy::Principal, u64)>,
    epoch: u64,
}
impl Broker {
    fn vault(&self) -> Result<Vault> {
        use std::os::unix::fs::MetadataExt;
        storage::directory(&self.dir)?;
        let actual = fs::metadata(&self.dir)?;
        let locked = self._guard.metadata()?;
        ensure!(
            actual.dev() == locked.dev() && actual.ino() == locked.ino(),
            "profile directory replaced"
        );
        ensure!(
            storage::Stamp::read(&self.dir.join(".sable.vault"))? == self.vault_stamp,
            "vault changed outside daemon"
        );
        Vault::unlock(
            &self.dir.join(".sable.vault"),
            None,
            false,
            Some((&self.slot, &self.root)),
        )
    }
    fn journal(&self) -> PathBuf {
        self.dir.join(".sable.leases")
    }
    fn cipher(&self) -> Result<XChaCha20Poly1305> {
        let mut k = Locked::new(32)?;
        hkdf::Hkdf::<sha2::Sha256>::new(None, &self.root)
            .expand(b"sable-leases-v3", &mut k)
            .map_err(|_| anyhow::anyhow!("key derivation"))?;
        Ok(XChaCha20Poly1305::new_from_slice(&k)?)
    }
    fn load(&mut self) -> Result<()> {
        let path = self.journal();
        if storage::Stamp::read(&path)?.is_none() {
            return Ok(());
        }
        let mut b = vec![];
        storage::open(&path, OpenOptions::new().read(true))?
            .take(65537)
            .read_to_end(&mut b)?;
        ensure!((40..=65536).contains(&b.len()), "bad journal size");
        let plain = self
            .cipher()?
            .decrypt(
                (&b[..24]).into(),
                Payload {
                    msg: &b[24..],
                    aad: &self.slot,
                },
            )
            .map_err(|_| anyhow::anyhow!("bad journal"))?;
        self.leases = serde_json::from_slice(&plain)?;
        Ok(())
    }
    fn sync(&mut self) -> Result<()> {
        let path = self.journal();
        if self.leases.is_empty() {
            fs::remove_file(&path)?;
        } else {
            let mut nonce = [0; 24];
            OsRng.try_fill_bytes(&mut nonce)?;
            let ciphertext = self
                .cipher()?
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        msg: &serde_json::to_vec(&self.leases)?,
                        aad: &self.slot,
                    },
                )
                .map_err(|_| anyhow::anyhow!("journal encryption"))?;
            let mut tmp = tempfile::NamedTempFile::new_in(&self.dir)?;
            tmp.write_all(&nonce)?;
            tmp.write_all(&ciphertext)?;
            tmp.as_file().sync_all()?;
            tmp.persist(&path)?;
        }
        self.journal_stamp = storage::Stamp::read(&path)?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
    fn log(
        &mut self,
        v: &Vault,
        action: &str,
        pid: i32,
        l: Option<&Lease>,
        command: &str,
    ) -> Result<()> {
        self.commit(
            v,
            State::decode(&v.plain, false)?,
            action,
            pid,
            l,
            command,
            None,
        )
    }
    fn commit(
        &mut self,
        v: &Vault,
        mut s: State,
        action: &str,
        pid: i32,
        l: Option<&Lease>,
        command: &str,
        decision: Option<DecisionLog>,
    ) -> Result<()> {
        let lock = storage::open(
            &self.dir.join(".sable.lock"),
            OpenOptions::new().write(true).create(true),
        )?;
        fs2::FileExt::try_lock_exclusive(&lock)?;
        ensure!(
            storage::Stamp::read(&self.dir.join(".sable.vault"))? == self.vault_stamp,
            "vault changed during transaction"
        );

        let mut file = storage::open(
            &self.dir.join(".sable.audit.jsonl"),
            OpenOptions::new().read(true).append(true),
        )?;
        let pending = audit::verify_chain(&mut file, &v.keys[32..], &s)?;
        ensure!(
            pending
                .iter()
                .all(|id| self.leases.iter().any(|l| &l.id == id)),
            "journal missing audited lease"
        );
        let trace = Trace {
            peer_pid: pid,
            lease_id: l.map(|r| r.id.clone()),
            role: l.map(|r| r.role.clone()),
            decision,
        };
        let keys = if command.is_empty() {
            vec![]
        } else {
            s.secrets.keys().filter(|k| !reserved(k)).cloned().collect()
        };
        let line = audit::prepare(
            &v.keys[32..],
            &mut s,
            action,
            (!command.is_empty()).then(|| command.into()),
            keys,
            v.quorum,
            &v.indices,
            Some(trace),
        )?;
        let path = self.dir.join(".sable.vault");
        let before = storage::Stamp::new(&file.metadata()?);
        v.save(&path, &s, || {
            ensure!(
                storage::Stamp::read(&path)? == self.vault_stamp
                    && storage::Stamp::read(&self.dir.join(".sable.audit.jsonl"))? == Some(before),
                "profile changed during commit"
            );
            audit::append(&mut file, &line)
        })?;
        self.vault_stamp = storage::Stamp::read(&path)?;
        Ok(())
    }

    // Invalidate all selected leases before the first await. A failed or
    // cancelled revoke must never make a lease eligible for renewal again.
    fn start_cleanup(
        &mut self,
        select: impl Fn(&Lease) -> bool,
    ) -> Result<tokio::task::JoinSet<Result<String>>> {
        let mut tasks = tokio::task::JoinSet::new();
        let mut due = Vec::new();
        for l in &mut self.leases {
            if select(l) {
                l.deadline = None;
                due.push(l.clone());
            }
        }
        if due.is_empty() {
            return Ok(tasks);
        }
        let v = Vault::read_from(
            self.cleanup_snapshot.as_slice(),
            self.cleanup_snapshot.len(),
            None,
            false,
            Some((&self.slot, &self.root)),
        )?;
        let state = State::decode(&v.plain, false)?;
        for l in due {
            let provider = providers::resolve(&state, &l.role);
            tasks.spawn(async move {
                let (p, db) = provider?;
                ensure!(db == l.target_db, "target changed");
                timeout(IO, p.revoke(&l)).await??;
                Ok(l.id)
            });
        }
        Ok(tasks)
    }
    fn finish_revoke(&mut self, id: &str, pid: Option<i32>) -> Result<()> {
        let index = self
            .leases
            .iter()
            .position(|l| l.id == id)
            .context("unknown lease")?;
        let l = self.leases[index].clone();
        let v = self.vault()?;
        self.log(
            &v,
            "LEASE_REVOKE",
            pid.unwrap_or(l.holder_pid),
            Some(&l),
            "",
        )?;
        self.leases.remove(index);
        if let Err(error) = self.sync() {
            self.leases.insert(index, l);
            return Err(error);
        }
        Ok(())
    }
    async fn cleanup(&mut self, pid: Option<i32>, select: impl Fn(&Lease) -> bool) -> Result<()> {
        let mut tasks = self.start_cleanup(select)?;
        let mut failed = false;
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok(Ok(id)) => failed |= self.finish_revoke(&id, pid).is_err(),
                _ => failed = true,
            }
        }
        ensure!(!failed, "pending revocation");
        Ok(())
    }
    /// Drop the VRK before waiting for network cleanup. The next unlock
    /// reconciles and audits each authenticated intent.
    pub async fn seal(mut self) -> Result<()> {
        let mut tasks = self.start_cleanup(|_| true)?;
        drop(self);
        let mut failed = false;
        while let Some(result) = tasks.join_next().await {
            failed |= !matches!(result, Ok(Ok(_)))
        }
        ensure!(!failed, "pending cleanup on next unseal");
        Ok(())
    }
    pub fn next_poll(&self) -> Instant {
        let limit = Instant::now() + Duration::from_millis(150);
        self.leases
            .iter()
            .filter_map(|l| l.deadline)
            .filter(|d| *d > Instant::now())
            .min()
            .map_or(limit, |d| d.min(limit))
    }
    pub async fn reap(&mut self, all: bool) -> Result<()> {
        self.cleanup(None, |l| {
            all || l.expires_at <= now()
                || l.deadline.is_none_or(|d| d <= Instant::now())
                || l.holder.as_ref().is_some_and(|p| !p.alive())
        })
        .await
    }
    async fn issue(&mut self, r: &Request<'_>, peer: Option<&Peer>) -> Result<Frame> {
        let pid = peer.map_or(0, |p| p.pid);
        ensure!(
            self.leases.len() < 64 && (1..=86400).contains(&r.ttl),
            "invalid ttl or capacity"
        );
        ensure!(
            r.op != "dsn" || r.arg.starts_with("pg:"),
            "invalid provider"
        );
        let v = self.vault()?;
        let mut s = State::decode(&v.plain, false)?;
        // Reject a damaged audit chain before making any external change.
        let mut file = storage::open(
            &self.dir.join(".sable.audit.jsonl"),
            OpenOptions::new().read(true),
        )?;
        audit::verify_chain(&mut file, &v.keys[32..], &s)?;
        let (p, target_db) = providers::resolve(&s, r.arg)?;
        let mut random = [0; 16];
        OsRng.try_fill_bytes(&mut random)?;
        let id = hex::encode(random);
        let issued_at = now();
        let l = Lease {
            username: format!("sbl_tmp_{id}"),
            provider: r.arg.split_once(':').unwrap().0.into(),
            id: id.clone(),
            role: r.arg.into(),
            target_db,
            holder_pid: pid,
            holder: peer.cloned(),
            issued_at,
            expires_at: issued_at + 1000 * r.ttl,
            deadline: Some(Instant::now() + Duration::from_secs(r.ttl)),
        };
        // An unacknowledged intent is due immediately, even on ambiguous network failure.
        let mut intent = l.clone();
        intent.deadline = None;
        self.leases.push(intent);
        if let Err(error) = self.sync() {
            self.leases.pop();
            return Err(error);
        }
        let creds = timeout(IO, p.mint(&l)).await??;
        self.policy(&v)?;
        ensure!(
            peer.is_none_or(Peer::alive) && l.expires_at > now(),
            "expired while issuing"
        );
        self.log(&v, "LEASE_MINT", pid, Some(&l), r.command)?;
        if matches!(r.op, "dsn" | "scoped") || peer.is_none() {
            s.secrets.clear()
        } else {
            s.secrets.retain(|k, _| !reserved(k));
        }
        s.secrets.insert(
            if l.provider == "pg" {
                "DATABASE_URL"
            } else {
                "REDIS_URL"
            }
            .into(),
            Secret {
                value: creds.url.as_bytes(),
                created_at: issued_at,
                version: 1,
            },
        );
        let reply = Frame::reply(Reply {
            status: id,
            env: s.secrets,
            password: creds.password.as_bytes(),
        })?;
        ensure!(
            peer.is_none_or(Peer::alive)
                && l.expires_at > now()
                && l.deadline.is_some_and(|d| d > Instant::now())
                && storage::Stamp::read(&self.journal())? == self.journal_stamp,
            "lease no longer deliverable"
        );
        *self.leases.last_mut().unwrap() = l;
        Ok(reply)
    }
    pub async fn dispatch(current: &mut Option<Self>, peer: &Peer, f: &Frame) -> Result<Frame> {
        ensure!(peer.alive(), "peer exited");
        let pid = peer.pid;
        let mut r: Request = f.decode()?;
        ensure!(f.canonical(&r)?, "noncanonical RPC");
        ensure!(
            r.command.len() <= 1024
                && !crate::share::looks_like_share(r.command.as_bytes())
                && r.arg.len() <= 2048,
            "invalid request"
        );
        ensure!(
            matches!(r.op, "unseal" | "apply" | "initialize" | "rotate")
                || r.credentials.is_empty(),
            "unexpected credentials"
        );
        if r.op == "status" {
            return Frame::status(if current.is_some() {
                "unsealed"
            } else {
                "sealed"
            });
        }
        if r.op == "seal" {
            if let Some(b) = current.take() {
                b.seal().await?;
            }
            return Frame::status("sealed");
        }
        let dir = PathBuf::from(r.root);
        if r.op == "unseal" {
            ensure!(
                current.is_none() && dir.is_absolute() && !r.credentials.is_empty(),
                "invalid unseal"
            );
            storage::directory(&dir)?;
            let guard = guard(&dir, true)?;
            let vault_stamp = storage::Stamp::read(&dir.join(".sable.vault"))?;
            let journal_stamp = storage::Stamp::read(&dir.join(".sable.leases"))?;
            let mut cleanup_snapshot = Vec::new();
            storage::open(&dir.join(".sable.vault"), OpenOptions::new().read(true))?
                .take(crate::vault::MAX_FILE + 1)
                .read_to_end(&mut cleanup_snapshot)?;
            let v = Vault::read_from(
                cleanup_snapshot.as_slice(),
                cleanup_snapshot.len(),
                Some(r.credentials),
                false,
                None,
            )?;
            let mut b = Self {
                dir,
                _guard: guard,
                slot: v.slot().to_vec(),
                cleanup_snapshot,
                root: Locked::new(32)?,
                leases: vec![],
                vault_stamp,
                journal_stamp,
                cache: Default::default(),
                sessions: Default::default(),
                epoch: rand::random(),
            };
            b.root
                .copy_from_slice(&v.root.as_ref().context("missing root")?.0);
            b.load()?;
            if let Err(e) = b.policy(&v) {
                drop(v);
                let _ = b.seal().await;
                return Err(e);
            }
            if let Err(error) = b.log(&v, "UNSEAL", pid, None, "") {
                // A damaged audit log must not prevent provider cleanup of
                // records already authenticated by the independent journal.
                drop(v);
                let _ = b.seal().await;
                return Err(error);
            }
            drop(v);
            timeout(Duration::from_secs(12), b.reap(true)).await??;
            ensure!(peer.alive(), "peer exited during unseal");
            *current = Some(b);
            return Frame::status("unsealed");
        }
        let b = current.as_mut().context("sealed")?;
        ensure!(dir == b.dir, "different profile");
        if !matches!(r.op, "revoke" | "list") {
            ensure!(
                storage::Stamp::read(&b.journal())? == b.journal_stamp,
                "journal changed"
            );
        }
        if matches!(
            r.op,
            "apply" | "initialize" | "rotate" | "bundle" | "eval" | "work"
        ) {
            return b.local(&r, peer).await;
        }
        if matches!(r.op, "run" | "acquire" | "dsn" | "renew") {
            let v = b.vault()?;
            if b.policy(&v)?.is_some() {
                if r.op == "renew" {
                    let role = b
                        .leases
                        .iter()
                        .find(|l| l.id == r.arg && l.holder_pid == pid)
                        .context("lease")?
                        .role
                        .clone();
                    r.ttl = b.authorize_renew(&v, pid, &role, r.ttl)?;
                } else {
                    return b.local_legacy(&r, peer).await;
                }
            }
        }
        match r.op {
            "list" => Frame::reply(Reply {
                status: serde_json::to_string(&b.leases)?,
                ..Default::default()
            }),
            "run" => {
                let v = b.vault()?;
                b.log(&v, "RUN", pid, None, r.command)?;
                let mut s = State::decode(&v.plain, false)?;
                s.secrets.retain(|k, _| !reserved(k));
                Frame::reply(Reply {
                    status: "ok".into(),
                    env: s.secrets,
                    ..Default::default()
                })
            }
            "acquire" | "dsn" => b.issue(&r, Some(peer)).await,
            "revoke" => {
                ensure!(
                    r.arg.len() == 32 && r.arg.bytes().all(|c| c.is_ascii_hexdigit()),
                    "invalid lease id"
                );
                b.cleanup(Some(pid), |l| l.id == r.arg).await?;
                Frame::status("revoked")
            }
            "renew" => {
                let i = b
                    .leases
                    .iter()
                    .position(|l| l.id == r.arg)
                    .context("unknown lease")?;
                let mut l = b.leases[i].clone();
                ensure!(
                    l.holder_pid == pid
                        && l.holder.as_ref().is_some_and(Peer::alive)
                        && l.expires_at > now()
                        && l.deadline.is_some_and(|d| d > Instant::now())
                        && (1..=86400).contains(&r.ttl),
                    "invalid renewal"
                );
                l.expires_at = now() + 1000 * r.ttl;
                l.deadline = Some(Instant::now() + Duration::from_secs(r.ttl));
                let v = b.vault()?;
                let state = State::decode(&v.plain, false)?;
                let mut file = storage::open(
                    &b.dir.join(".sable.audit.jsonl"),
                    OpenOptions::new().read(true),
                )?;
                ensure!(
                    audit::verify_chain(&mut file, &v.keys[32..], &state)?.contains(&l.id),
                    "missing authenticated mint"
                );
                let (p, db) = providers::resolve(&state, &l.role)?;
                ensure!(db == l.target_db, "target changed");
                b.leases[i].deadline = None;
                timeout(IO, p.renew(&l)).await??;
                ensure!(peer.alive() && l.expires_at > now(), "renewal expired");
                b.log(&v, "LEASE_RENEW", pid, Some(&l), "")?;
                b.leases[i] = l;
                if let Err(error) = b.sync() {
                    b.leases[i].deadline = None;
                    return Err(error);
                }
                Frame::status("renewed")
            }
            _ => anyhow::bail!("unknown request"),
        }
    }
}

mod identity;
use identity::DecisionLog;
