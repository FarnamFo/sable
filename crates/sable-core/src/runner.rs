use crate::{crypto::Locked, vault::State};
use aho_corasick::AhoCorasick;
use anyhow::Result;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use std::{
    ffi::OsStr,
    io::{self, IsTerminal, Read, Write},
    os::unix::{ffi::OsStrExt, process::ExitStatusExt},
    process::{Child, Command, Stdio},
};
use zeroize::Zeroizing;
pub struct Filter {
    ac: AhoCorasick,
    labels: Vec<String>,
}
impl Filter {
    fn pipe(&self, mut input: impl Read, mut out: impl Write, mut buf: Locked) -> Result<()> {
        let mut held = 0;
        let mut covered = 0;
        loop {
            let n = input.read(&mut buf[held..])?;
            let end = held + n;
            let limit = if n == 0 {
                end
            } else {
                end.saturating_sub(self.ac.max_pattern_len().saturating_sub(1))
            };
            // Keep the undecided suffix, including any overlaps with a previous match.
            let mut spans = vec![None; limit];
            for m in self.ac.find_overlapping_iter(&buf[..end]) {
                if m.start() < limit {
                    let span = &mut spans[m.start()];
                    if span.is_none_or(|(e, _)| m.end() > e) {
                        *span = Some((m.end(), m.pattern().as_usize()));
                    }
                }
            }
            let mut start = covered;
            for (i, span) in spans.into_iter().enumerate() {
                if let Some((e, id)) = span {
                    if i >= start {
                        out.write_all(&buf[start..i])?;
                        out.write_all(self.labels[id].as_bytes())?;
                    }
                    start = start.max(e);
                }
            }
            if start < limit {
                out.write_all(&buf[start..limit])?;
            }
            out.flush()?;
            covered = start.saturating_sub(limit);
            if n == 0 {
                break;
            }
            buf.copy_within(limit..end, 0);
            held = end - limit;
        }
        Ok(())
    }
}
pub struct Running {
    child: Child,
    filter: Filter,
    buffers: [Locked; 2],
}
pub fn spawn(s: &State, args: &[String], password: Option<&[u8]>) -> Result<Running> {
    let mut cmd = Command::new(&args[0]);
    // The credentials stream may contain extra shares or be seekable.
    if !io::stdin().is_terminal() {
        cmd.stdin(Stdio::null());
    } else {
        // Discard any pasted typeahead before handing the terminal to the child.
        if unsafe { libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    cmd.args(&args[1..])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.env_remove("SABLE_SESSION")
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL");
    for name in std::env::vars_os().map(|(k, _)| k) {
        if name.as_bytes().starts_with(b"SABLE_PG_") || name.as_bytes().starts_with(b"SABLE_REDIS_")
        {
            cmd.env_remove(name);
        }
    }
    let mut patterns = Vec::new();
    let mut labels = Vec::new();
    for (name, secret) in &s.secrets {
        cmd.env(name, OsStr::from_bytes(secret.value));
    }
    for (name, v) in s
        .secrets
        .iter()
        .map(|(k, s)| (k.as_str(), s.value))
        .chain(password.map(|v| ("LEASE_PASSWORD", v)))
    {
        let mut variants = vec![Zeroizing::new(v.to_vec())];
        for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
            variants.push(Zeroizing::new(engine.encode(v).into_bytes()));
        }
        // Component, path, and form encodings. Preallocate to avoid leaving
        // partial copies behind during growth.
        for (slash, plus) in [(false, false), (true, false), (false, true)] {
            for upper in [true, false] {
                let mut url = Zeroizing::new(Vec::with_capacity(3 * v.len()));
                for &b in v {
                    if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || (slash && b == b'/') {
                        url.push(b);
                    } else if plus && b == b' ' {
                        url.push(b'+');
                    } else if upper {
                        write!(&mut *url, "%{b:02X}")?;
                    } else {
                        write!(&mut *url, "%{b:02x}")?;
                    }
                }
                variants.push(url);
            }
        }
        variants.sort_unstable_by(|a, b| a.as_slice().cmp(b.as_slice()));
        variants.dedup_by(|a, b| a.as_slice() == b.as_slice());
        for pattern in variants {
            patterns.push(pattern);
            labels.push(format!("[REDACTED:{name}]"));
        }
    }
    let ac = AhoCorasick::new(patterns.iter().map(|p| p.as_slice()))
        .map_err(|_| anyhow::anyhow!("cannot construct output filter"))?;
    // Fail closed before giving a child credentials if memory locking fails.
    let size = 8192 + ac.max_pattern_len();
    let buffers = [Locked::new(size)?, Locked::new(size)?];
    Ok(Running {
        child: cmd.spawn()?,
        filter: Filter { ac, labels },
        buffers,
    })
}
pub fn wait(running: Running) -> Result<i32> {
    wait_then(running, || Ok(()))
}
pub fn wait_then(running: Running, cleanup: impl FnOnce() -> Result<()>) -> Result<i32> {
    let Running {
        mut child,
        filter: f,
        buffers: [out, err],
    } = running;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    std::thread::scope(|scope| -> Result<i32> {
        let a = scope.spawn(|| f.pipe(stdout, io::stdout(), out));
        let b = scope.spawn(|| f.pipe(stderr, io::stderr(), err));
        let status = child.wait();
        // Descendants may keep the output pipes open after the direct child exits.
        let cleaned = cleanup();
        let status = status?;
        cleaned?;
        a.join().unwrap()?;
        b.join().unwrap()?;
        Ok(status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
    })
}

#[test]
fn overlapping_values_at_every_split() -> Result<()> {
    let filter = Filter {
        ac: AhoCorasick::new(["abc", "abcdef", "defghi"])?,
        labels: vec!["short".into(), "long".into(), "suffix".into()],
    };
    let data = b"before abcdefghi abc";
    for split in 0..=data.len() {
        let mut output = Vec::new();
        let input = data[..split].chain(&data[split..]);
        filter.pipe(input, &mut output, Locked::new(8192)?)?;
        assert_eq!(output, b"before long short", "split {split}");
    }
    Ok(())
}
