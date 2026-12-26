mod audit;
mod crypto;
mod runner;
mod storage;
mod vault;
use anyhow::{bail, ensure, Result};
use crypto::Locked;
use std::{fs::OpenOptions, path::Path};
use vault::{Secret, State, Vault};
struct Echo(libc::termios);
impl Drop for Echo {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.0);
        }
        eprintln!();
    }
}
fn input(label: &str) -> Result<(Locked, usize)> {
    let mut b = Locked::new(4097)?;
    let _guard = unsafe {
        if libc::isatty(0) == 1 {
            let mut t = std::mem::zeroed();
            ensure!(
                libc::tcgetattr(0, &mut t) == 0,
                "cannot read terminal settings"
            );
            let guard = Echo(t);
            t.c_lflag &= !libc::ECHO;
            ensure!(
                libc::tcsetattr(0, libc::TCSANOW, &t) == 0,
                "cannot hide input"
            );
            eprint!("{label}: ");
            Some(guard)
        } else {
            None
        }
    };
    for i in 0..b.len() {
        let n = unsafe { libc::read(0, b.as_mut_ptr().add(i).cast(), 1) };
        ensure!(n >= 0, "input failed");
        if n == 0 || b[i] == b'\n' {
            ensure!(i > 0, "empty input");
            return Ok((b, i));
        }
        ensure!(b[i] != 0, "NUL in input");
    }
    bail!("input exceeds 4096 bytes")
}
pub enum Action {
    Init,
    Set(String),
    Delete(String),
    List,
    Run(Vec<String>),
    Verify,
}
pub fn execute(root: &Path, action: Action) -> Result<(Vec<String>, i32)> {
    let lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    ensure!(
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) } == 0,
        "cannot disable core dumps"
    );
    let path = root.join(".sable.vault");
    let log = root.join(".sable.audit.jsonl");
    if let Action::Set(k) | Action::Delete(k) = &action {
        ensure!(
            !k.is_empty()
                && k.len() <= 128
                && k.bytes().enumerate().all(|(i, b)| b == b'_'
                    || b.is_ascii_alphabetic()
                    || (i > 0 && b.is_ascii_digit())),
            "invalid environment key"
        );
    }
    if let Action::Run(args) = &action {
        ensure!(!args.is_empty() && !args[0].is_empty(), "missing command");
    }
    storage::directory(root)?;
    let lock = storage::open(
        &root.join(".sable.lock"),
        OpenOptions::new().create(true).write(true),
    )?;
    fs2::FileExt::lock_exclusive(&lock)?;
    let init = matches!(action, Action::Init);
    if init {
        ensure!(
            !path.try_exists()? && !log.try_exists()?,
            "already initialized"
        )
    } else {
        ensure!(path.is_file(), "vault not initialized")
    }
    let (pass, n) = input("Master passphrase")?;
    let v = if init {
        Vault::new(&pass[..n])?
    } else {
        Vault::open(&path, &pass[..n])?
    };
    drop(pass);
    let mut state: State = if init {
        State::default()
    } else {
        cbor4ii::serde::from_slice(&v.plain)
            .map_err(|_| anyhow::anyhow!("invalid vault payload"))?
    };
    let mut audit_file = if init {
        None
    } else {
        let mut file = storage::open(
            &log,
            OpenOptions::new()
                .read(true)
                .append(!matches!(action, Action::List | Action::Verify)),
        )
        .map_err(|_| anyhow::anyhow!("audit unavailable or unsafe at line 1"))?;
        audit::verify_chain(&mut file, &v.keys[32..], &state)?;
        Some(file)
    };
    let names = || state.secrets.keys().cloned().collect::<Vec<_>>();
    let value;
    let mut args = None;
    let (event, keys) = match action {
        Action::Init => ("INIT", vec![]),
        Action::Verify => return Ok((vec![], 0)),
        Action::List => return Ok((names(), 0)),
        Action::Delete(k) => {
            ensure!(state.secrets.remove(&k).is_some(), "unknown key");
            ("DELETE", vec![k])
        }
        Action::Set(k) => {
            let n;
            (value, n) = input("Secret value")?;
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
            args = Some(a);
            ("RUN", names())
        }
    };
    let command = args.as_ref().map(|a| a[0].clone());
    let line = audit::prepare(&v.keys[32..], &mut state, event, command, keys)?;
    v.save(&path, &state, || {
        let mut file = match audit_file.take() {
            Some(file) => file,
            None => storage::open(&log, OpenOptions::new().create_new(true).append(true))?,
        };
        audit::append(&mut file, &line)
    })?;
    if let Some(a) = args {
        let child = runner::spawn(&state, &a)?;
        drop(state);
        drop(v);
        drop(lock);
        return Ok((vec![], runner::wait(child)?));
    }
    Ok((vec![], 0))
}
