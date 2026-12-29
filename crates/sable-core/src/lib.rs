mod audit;
pub mod broker;
mod crypto;
mod inventory;
pub mod network;
mod oidc;
pub mod peer;
mod pki;
pub use pki::ssh::AgentKey;
pub mod policy;
pub mod providers;
pub mod rpc;
pub use inventory::check;
mod runner;
mod shamir;
mod share;
mod storage;
pub use shamir::{Quorum, ShareError};
mod vault;
use anyhow::{bail, ensure, Result};
use crypto::Locked;
use std::{fs::OpenOptions, path::Path};
use vault::{Secret, State, Vault};
// FD 0 and terminal settings are process-wide, including while PyO3 releases
// the GIL. Hold one guard across the complete credential exchange.
static SESSION: std::sync::Mutex<()> = std::sync::Mutex::new(());
struct Echo(libc::termios);
impl Echo {
    fn hide() -> Result<Option<Self>> {
        unsafe {
            if libc::isatty(0) != 1 {
                return Ok(None);
            }
            let mut t = std::mem::zeroed();
            ensure!(
                libc::tcgetattr(0, &mut t) == 0,
                "cannot read terminal settings"
            );
            let saved = Self(t);
            t.c_lflag &= !(libc::ECHO | libc::ECHONL);
            ensure!(
                libc::tcsetattr(0, libc::TCSANOW, &t) == 0,
                "cannot hide input"
            );
            Ok(Some(saved))
        }
    }
}
impl Drop for Echo {
    fn drop(&mut self) {
        // Do not leave pasted bearer shares queued for the caller's shell.
        // TCSAFLUSH also waits for output to drain and can deadlock on a PTY.
        unsafe {
            libc::tcflush(0, libc::TCIFLUSH);
        }
        while unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.0) } != 0 {
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                break;
            }
        }
    }
}
fn input(label: &str) -> Result<(Locked, usize)> {
    use std::io::Write;
    let mut b = Locked::new(4097)?;
    let tty = unsafe { libc::isatty(0) } == 1;
    if tty {
        let mut t = unsafe { std::mem::zeroed::<libc::termios>() };
        ensure!(
            unsafe { libc::tcgetattr(0, &mut t) } == 0 && t.c_lflag & libc::ECHO == 0,
            "input masking unavailable"
        );
        write!(std::io::stderr(), "{label}: ")?;
    }
    for i in 0..b.len() {
        let n = unsafe { libc::read(0, b.as_mut_ptr().add(i).cast(), 1) };
        ensure!(n >= 0, "input failed");
        if n == 0 || b[i] == b'\n' {
            if tty {
                writeln!(std::io::stderr())?;
            }
            ensure!(i > 0, "empty input");
            return Ok((b, i));
        }
        ensure!(b[i] != 0, "NUL in input");
    }
    bail!("input exceeds 4096 bytes")
}
pub enum Action {
    Init(Option<Quorum>),
    Rekey(Quorum),
    RotateRoot(Quorum),
    Migrate,
    Set(String),
    Delete(String),
    List,
    Run(Vec<String>),
    Verify,
    Inventory,
}
fn valid_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 128
        && k.bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
}
pub fn execute(root: &Path, action: Action) -> Result<(Vec<String>, i32)> {
    let _session = SESSION
        .try_lock()
        .map_err(|_| anyhow::anyhow!("broker session already active"))?;
    no_core()?;
    if let Action::Run(args) = &action {
        if let Some(code) = rpc::try_run(root, args, None, 0)? {
            return Ok((vec![], code));
        }
    }
    let path = root.join(".sable.vault");
    let log = root.join(".sable.audit.jsonl");
    if let Action::Set(k) | Action::Delete(k) = &action {
        ensure!(
            valid_key(k) && !share::looks_like_share(k.as_bytes()),
            "invalid environment key"
        );
    }
    if let Action::Run(args) = &action {
        ensure!(!args.is_empty() && !args[0].is_empty(), "missing command");
        ensure!(
            !args
                .iter()
                .any(|arg| share::looks_like_share(arg.as_bytes())),
            "unexpected share in command"
        );
    }
    storage::directory(root)?;
    let _session_lock = if matches!(action, Action::List | Action::Verify | Action::Inventory) {
        None
    } else {
        let guard = broker::guard(root, false)?;
        if root.join(".sable.leases").try_exists()? && !matches!(action, Action::Run(_)) {
            bail!("recover pending leases with sabled before modifying the vault");
        }
        Some(guard)
    };
    let lock = storage::open(
        &root.join(".sable.lock"),
        OpenOptions::new().create(true).write(true),
    )?;
    fs2::FileExt::lock_exclusive(&lock)?;
    let init = matches!(action, Action::Init(_));
    let snapshot =
        || -> Result<_> { Ok((storage::Stamp::read(&path)?, storage::Stamp::read(&log)?)) };
    let original = snapshot()?;
    let ensure_current = || -> Result<()> {
        ensure!(
            snapshot()? == original,
            "vault or audit file changed during operation"
        );
        Ok(())
    };
    if init {
        ensure!(
            original.0.is_none() && original.1.is_none(),
            "already initialized"
        );
    } else {
        ensure!(original.0.is_some(), "vault not initialized");
    }
    let echo = if matches!(action, Action::Init(Some(_))) {
        None
    } else {
        Echo::hide()?
    };
    let pass = if matches!(action, Action::Init(None) | Action::Migrate) {
        Some(input("Master passphrase")?)
    } else {
        None
    };
    let provided = pass.as_ref().map(|(p, n)| &p[..*n]);
    let v = match action {
        Action::Init(Some(q)) => Vault::create(Some(q), &[], None)?,
        Action::Init(None) => Vault::new(provided.unwrap())?,
        _ => Vault::open(&path, provided, matches!(action, Action::Migrate))?,
    };
    let mut state: State = if init {
        State::default()
    } else {
        State::decode(&v.plain, matches!(action, Action::Migrate))?
    };
    let mut audit_file = if init {
        None
    } else {
        let mut file = storage::open(
            &log,
            OpenOptions::new().read(true).append(!matches!(
                action,
                Action::List | Action::Verify | Action::Inventory
            )),
        )
        .map_err(|_| anyhow::anyhow!("audit unavailable or unsafe at line 1"))?;
        let pending = audit::verify_chain(&mut file, &v.keys[32..], &state)?;
        ensure!(
            pending.is_empty()
                || matches!(action, Action::List | Action::Verify | Action::Inventory),
            "unreconciled leases, restore journal and unseal first"
        );
        Some(file)
    };
    ensure_current()?;
    let replacement = match action {
        Action::Rekey(q) => Some(Vault::create(Some(q), &[], Some(&v))?),
        Action::RotateRoot(q) => {
            // Keep only the former audit subkey. New ID, root, KEK and signing key.
            state.retired.push(vault::Legacy {
                count: state.count,
                key: &v.keys[32..],
            });
            Some(Vault::create(Some(q), &[], None)?)
        }
        Action::Migrate => {
            state.legacy = Some(vault::Legacy {
                count: state.count,
                key: &v.keys[32..],
            });
            Some(Vault::new(provided.unwrap())?)
        }
        _ => None,
    };
    drop(pass);
    let writer = replacement.as_ref().unwrap_or(&v);
    if matches!(action, Action::RotateRoot(_)) {
        let old = &v.root.as_ref().unwrap().0;
        let new = &writer.root.as_ref().unwrap().0;
        if let Some(ca) = &mut state.pki {
            ca.rewrap(old, new)?;
        }
        if let Some(tag) = &state.policy_mac {
            let (_, _, before) = policy::load(root, old, Some(tag))?;
            let (_, new_tag, after) = policy::load(root, new, None)?;
            ensure!(before == after, "policy changed");
            state.policy_mac = Some(new_tag);
        }
    }
    ensure!(
        !matches!(action, Action::Run(_)) || (state.policy_mac.is_none() && state.pki.is_none()),
        "signed policy requires sabled"
    );
    let names = || state.secrets.keys().cloned().collect::<Vec<_>>();
    let value;
    let mut args = None;
    let (event, keys) = match action {
        Action::Init(None) => ("INIT", vec![]),
        Action::Init(Some(_)) => ("INIT_SHAMIR", vec![]),
        Action::Rekey(_) => ("REKEY", vec![]),
        Action::Migrate => ("MIGRATE", vec![]),
        Action::RotateRoot(_) => ("ROTATE_ROOT", vec![]),
        Action::Inventory => return Ok((vec![v.refresh_inventory(root, &state)?], 0)),
        Action::Verify => return Ok((vec![], 0)),
        Action::List => return Ok((names(), 0)),
        Action::Delete(k) => {
            ensure!(state.secrets.remove(&k).is_some(), "unknown key");
            ("DELETE", vec![k])
        }
        Action::Set(k) => {
            let n;
            (value, n) = input("Secret value")?;
            ensure!(
                !share::looks_like_share(&value[..n]),
                "unexpected share in secret input"
            );
            let old = state.secrets.get(&k);
            let item = Secret {
                value: &value[..n],
                created_at: old.map_or_else(audit::now, |x| x.created_at),
                version: old.map_or(1, |x| x.version + 1),
            };
            state.secrets.insert(k.clone(), item);
            ensure!(
                state.secrets.len() <= 128
                    && state.secrets.values().map(|s| s.value.len()).sum::<usize>() <= 96 * 1024,
                "profile capacity exceeded"
            );
            ("SET", vec![k])
        }
        Action::Run(a) => {
            let names = || {
                state
                    .secrets
                    .keys()
                    .filter(|k| !broker::reserved(k))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            args = Some(a);
            ("RUN", names())
        }
    };
    drop(echo);
    let command = args.as_ref().map(|a| a[0].clone());
    let line = audit::prepare(
        &writer.keys[32..],
        &mut state,
        event,
        command,
        keys,
        writer.quorum,
        &v.indices,
        None,
    )?;
    ensure_current()?;
    writer.save(&path, &state, || {
        ensure_current()?;
        let mut file = match audit_file.take() {
            Some(file) => file,
            None => storage::open(&log, OpenOptions::new().create_new(true).append(true))?,
        };
        audit::append(&mut file, &line)
    })?;
    if let Some(a) = args {
        state.secrets.retain(|k, _| !broker::reserved(k));
        let child = runner::spawn(&state, &a, None)?;
        drop(_session_lock);
        drop(state);
        drop(v);
        drop(lock);
        return Ok((vec![], runner::wait(child)?));
    }
    Ok((vec![], 0))
}

pub fn no_core() -> Result<()> {
    let lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    ensure!(
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) } == 0,
        "cannot disable core dumps"
    );
    Ok(())
}
