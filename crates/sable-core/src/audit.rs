use crate::vault::State;
use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    time::{SystemTime, UNIX_EPOCH},
};
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    timestamp: u64,
    actor: u32,
    action: String,
    command: Option<String>,
    keys: Vec<String>,
    prev_hash: String,
}
#[derive(Serialize, Deserialize)]
struct Entry {
    payload: Event,
    entry_hmac: String,
}
fn sign(key: &[u8], e: &Event) -> Result<blake3::Hash> {
    let mut h = blake3::Hasher::new_keyed(key.try_into()?);
    h.update(e.prev_hash.as_bytes());
    h.update(&serde_json::to_vec(e)?);
    Ok(h.finalize())
}
const MAX_LINE: u64 = 64 * 1024;
pub fn verify_chain(file: &mut File, key: &[u8], s: &State) -> Result<()> {
    let mut prev = String::new();
    let mut count = 0;
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    loop {
        line.clear();
        let n = count + 1;
        match Read::by_ref(&mut reader)
            .take(MAX_LINE)
            .read_line(&mut line)
        {
            Ok(0) => break,
            Err(_) => bail!("invalid audit line {n}"),
            _ => {}
        }
        ensure!(
            line.ends_with('\n') && n <= s.count,
            "invalid audit line {n}"
        );
        let entry: Entry =
            serde_json::from_str(&line).map_err(|_| anyhow::anyhow!("invalid audit line {n}"))?;
        let tag = blake3::Hash::from_hex(&entry.entry_hmac)
            .map_err(|_| anyhow::anyhow!("invalid audit line {n}"))?;
        ensure!(
            entry.payload.prev_hash == prev
                && tag == sign(key, &entry.payload)?
                && tag.to_hex().as_str() == entry.entry_hmac
                && serde_json::to_string(&entry)? + "\n" == line,
            "invalid audit line {n}"
        );
        prev = entry.entry_hmac;
        count = n;
    }
    ensure!(count == s.count, "missing audit line {}", count + 1);
    ensure!(prev == s.tip, "audit tip mismatch at line {count}");
    Ok(())
}
pub fn prepare(
    key: &[u8],
    s: &mut State,
    action: &str,
    command: Option<String>,
    keys: Vec<String>,
) -> Result<String> {
    let payload = Event {
        timestamp: now(),
        actor: unsafe { libc::getuid() },
        action: action.into(),
        command,
        keys,
        prev_hash: s.tip.clone(),
    };
    s.tip = sign(key, &payload)?.to_hex().to_string();
    s.count += 1;
    let entry = Entry {
        payload,
        entry_hmac: s.tip.clone(),
    };
    let line = serde_json::to_string(&entry)? + "\n";
    ensure!(line.len() as u64 <= MAX_LINE, "audit entry too long");
    Ok(line)
}
pub fn append(f: &mut File, line: &str) -> Result<()> {
    f.write_all(line.as_bytes())?;
    f.sync_all()?;
    Ok(())
}
