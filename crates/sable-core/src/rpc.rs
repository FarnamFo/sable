use crate::{runner, storage, Locked, Secret, State, Vault};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

pub fn socket(create: bool) -> Result<PathBuf> {
    let uid = unsafe { libc::geteuid() };
    let dir = if let Some(base) = std::env::var_os("XDG_RUNTIME_DIR") {
        let base = PathBuf::from(base);
        ensure!(base.is_absolute(), "invalid runtime path");
        if create || base.try_exists()? {
            storage::directory(&base)?;
        }
        base.join("sable")
    } else {
        PathBuf::from(format!("/tmp/sable-{uid}"))
    };
    if create {
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e.into()),
            _ => {}
        }
    }
    match fs::symlink_metadata(&dir) {
        Ok(m) => ensure!(
            m.is_dir() && m.uid() == uid && m.mode() & 0o777 == 0o700,
            "unsafe runtime directory"
        ),
        Err(e) if !create && e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(dir.join("sabled.sock"))
}
pub fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            ensure!(
                m.file_type().is_socket()
                    && m.uid() == unsafe { libc::geteuid() }
                    && m.mode() & 0o777 == 0o600,
                "unsafe daemon socket"
            );
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
pub fn peer(s: &UnixStream) -> Result<crate::peer::Peer> {
    let c = s.peer_cred()?;
    ensure!(c.uid() == unsafe { libc::geteuid() }, "wrong uid");
    crate::peer::Peer::watch(c.pid().context("peer pid unavailable")?)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request<'a> {
    pub op: &'a str,
    pub root: &'a str,
    pub arg: &'a str,
    pub ttl: u64,
    pub command: &'a str,
    #[serde(borrow, with = "serde_bytes")]
    pub credentials: &'a [u8],
}
#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reply<'a> {
    pub status: String,
    #[serde(borrow)]
    pub env: std::collections::BTreeMap<String, Secret<'a>>,
    #[serde(borrow, with = "serde_bytes")]
    pub password: &'a [u8],
}
pub struct Frame(Locked, usize);
impl Frame {
    pub(crate) fn canonical(&self, value: &impl Serialize) -> Result<bool> {
        let other = Self::encode(value, self.1)?;
        Ok(self.1 == other.1 && self.0[..self.1] == other.0[..other.1])
    }
    pub fn activity(&self) -> bool {
        self.decode::<Request>().is_ok_and(|r| {
            matches!(
                r.op,
                "unseal"
                    | "run"
                    | "dsn"
                    | "acquire"
                    | "renew"
                    | "work"
                    | "initialize"
                    | "apply"
                    | "rotate"
            )
        })
    }
    pub(crate) fn encode(value: &impl Serialize, cap: usize) -> Result<Self> {
        let mut buf = Locked::new(cap)?;
        let mut out = &mut buf[..];
        cbor4ii::serde::to_writer(&mut out, value).map_err(|_| anyhow::anyhow!("RPC overflow"))?;
        let n = cap - out.len();
        Ok(Self(buf, n))
    }
    pub(crate) fn decode<'a, T: Deserialize<'a>>(&'a self) -> Result<T> {
        cbor4ii::serde::from_slice(&self.0[..self.1]).map_err(|_| anyhow::anyhow!("invalid RPC"))
    }
    pub(crate) fn reply(r: Reply) -> Result<Self> {
        Self::encode(&r, 160 * 1024)
    }
    pub fn status(status: &str) -> Result<Self> {
        Self::encode(
            &Reply {
                status: status.into(),
                ..Default::default()
            },
            1024,
        )
    }
    pub async fn read(s: &mut UnixStream, cap: usize) -> Result<Self> {
        let n = s.read_u32().await? as usize;
        ensure!(n > 0 && n <= cap, "invalid frame length");
        let mut b = Locked::new(n)?;
        s.read_exact(&mut b).await?;
        Ok(Self(b, n))
    }
    pub async fn send(&self, s: &mut (impl tokio::io::AsyncWrite + Unpin)) -> Result<()> {
        s.write_u32(self.1 as u32).await?;
        s.write_all(&self.0[..self.1]).await?;
        Ok(())
    }
}
fn exchange(root: &Path, op: &str, arg: &str, ttl: u64, command: &str) -> Result<Frame> {
    crate::no_core()?;
    let path = socket(false)?;
    ensure!(exists(&path)?, "start sabled first");
    let socket_stamp = storage::Stamp::read(&path)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut stream = timeout(Duration::from_secs(2), UnixStream::connect(&path)).await??;
            let server = peer(&stream)?;
            let verify = || -> Result<()> {
                ensure!(
                    server.alive()
                        && socket(false)? == path
                        && exists(&path)?
                        && storage::Stamp::read(&path)? == socket_stamp,
                    "daemon endpoint changed"
                );
                Ok(())
            };
            verify()?;
            let frame = {
                let input;
                let credentials = if matches!(op, "unseal" | "apply" | "initialize" | "rotate") {
                    let _lock = crate::SESSION
                        .try_lock()
                        .map_err(|_| anyhow::anyhow!("busy"))?;
                    let _echo = crate::Echo::hide()?;
                    input = Vault::prompt_credentials(&root.join(".sable.vault"))?;
                    &input.0[..input.1]
                } else {
                    &[]
                };
                Frame::encode(
                    &Request {
                        op,
                        root: root.to_str().context("invalid path")?,
                        arg,
                        ttl,
                        command,
                        credentials,
                    },
                    32768,
                )?
            };
            timeout(Duration::from_secs(15), async {
                verify()?;
                frame.send(&mut stream).await?;
                drop(frame);
                let f = Frame::read(&mut stream, 160 * 1024).await?;
                let r: Reply = f.decode()?;
                ensure!(
                    r.status != "denied",
                    "daemon rejected request (check seal, profile, credentials and provider)"
                );
                Ok(f)
            })
            .await?
        })
}
pub fn call(root: &Path, op: &str, arg: &str, ttl: u64) -> Result<(String, Option<String>)> {
    anyhow::ensure!(
        matches!(
            op,
            "seal" | "unseal" | "status" | "list" | "revoke" | "renew" | "dsn"
        ),
        "unsupported operation"
    );
    let f = exchange(root, op, arg, ttl, "")?;
    let r: Reply = f.decode()?;
    let dsn = if op == "dsn" {
        Some(
            std::str::from_utf8(r.env.get("DATABASE_URL").context("missing DSN")?.value)?
                .to_owned(),
        )
    } else {
        None
    };
    Ok((r.status, dsn))
}
pub fn try_run(root: &Path, args: &[String], lease: Option<&str>, ttl: u64) -> Result<Option<i32>> {
    ensure!(
        !args.is_empty()
            && !args[0].is_empty()
            && !args
                .iter()
                .any(|v| crate::share::looks_like_share(v.as_bytes())),
        "missing command or unexpected share in command"
    );
    if lease.is_none() && !exists(&socket(false)?)? {
        return Ok(None);
    }
    let _session = if lease.is_some() {
        Some(
            crate::SESSION
                .try_lock()
                .map_err(|_| anyhow::anyhow!("broker session already active"))?,
        )
    } else {
        None
    };
    let f = exchange(
        root,
        if lease.is_some() { "acquire" } else { "run" },
        lease.unwrap_or(""),
        ttl,
        &args[0],
    )?;
    let r: Reply = f.decode()?;
    let spawned = runner::spawn(
        &State {
            secrets: r.env,
            ..Default::default()
        },
        args,
        lease.map(|_| r.password),
    );
    let id = r.status;
    drop(f);
    let cleanup = || -> Result<()> {
        if lease.is_some() {
            call(root, "revoke", &id, 0)?;
        }
        Ok(())
    };
    match spawned {
        Ok(child) => runner::wait_then(child, cleanup).map(Some),
        Err(e) => {
            cleanup()?;
            Err(e)
        }
    }
}

pub fn identity(root: &Path, op: &str, arg: &str, ttl: u64) -> Result<(String, Vec<u8>)> {
    ensure!(
        matches!(
            op,
            "work" | "initialize" | "rotate" | "bundle" | "eval" | "apply"
        ),
        "identity op"
    );
    let f = exchange(root, op, arg, ttl, "")?;
    let reply: Reply = f.decode()?;
    Ok((reply.status, reply.password.to_vec()))
}
