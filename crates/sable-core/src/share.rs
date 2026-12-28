use crate::{
    crypto::Locked,
    input,
    shamir::{combine_shares, Quorum},
};
use anyhow::{anyhow, ensure, Result};
use bech32::{primitives::decode::CheckedHrpstring, Bech32m, Hrp};
use std::{
    fs::File,
    io::{IsTerminal, Write},
    os::{fd::AsFd, unix::fs::FileTypeExt},
};

const HRP: Hrp = Hrp::parse_unchecked("sblsh");
const SIZE: usize = 40;
pub fn emit(id: &[u8], q: Quorum, rows: &[u8]) -> Result<()> {
    let mut raw = Locked::new(SIZE)?;
    raw[0] = 2;
    raw[1..5].copy_from_slice(&id[..4]);
    raw[5] = q.k;
    raw[6] = q.n;
    // A duplicate descriptor avoids retaining shares in the stdout line buffer.
    let mut out = File::from(std::io::stdout().as_fd().try_clone_to_owned()?);
    let kind = out.metadata()?.file_type();
    ensure!(
        out.is_terminal() || kind.is_fifo() || kind.is_socket(),
        "share output requires a terminal or trusted pipe"
    );
    let mut text = Locked::new(77)?;
    text[76] = b'\n';
    for (i, row) in rows.chunks_exact(32).enumerate() {
        raw[7] = (i + 1) as u8;
        raw[8..].copy_from_slice(row);
        bech32::encode_to_writer::<Bech32m, _>(&mut &mut text[..76], HRP, &raw)
            .map_err(|_| anyhow!("cannot encode share"))?;
        out.write_all(&text)?;
    }
    out.flush()?;
    Ok(())
}
pub fn collect(id: &[u8], q: Quorum, remote: Option<&[u8]>) -> Result<(Locked, Vec<u8>)> {
    if let Some(lines) = remote {
        ensure!(lines.len() == q.k as usize * 76, "wrong share count");
    }
    let mut rows = Locked::new(q.k as usize * 32)?;
    let mut xs = Vec::new();
    for row in rows.chunks_exact_mut(32) {
        let local;
        let line = if let Some(lines) = remote {
            &lines[xs.len() * 76..][..76]
        } else {
            local = input(&format!("Share {} of {}", xs.len() + 1, q.k))?;
            &local.0[..local.1]
        };
        let x = decode(line, id, q, &xs, row)?;
        xs.push(x);
    }
    Ok((combine_shares(q, &xs, &rows)?, xs))
}

fn parse(line: &[u8]) -> Result<CheckedHrpstring<'_>> {
    ensure!(line.len() == 76, "invalid share length");
    let text = std::str::from_utf8(line).map_err(|_| anyhow!("invalid share text"))?;
    let checked = CheckedHrpstring::new::<Bech32m>(text)
        .map_err(|_| anyhow!("invalid Bech32m share checksum"))?;
    ensure!(checked.hrp() == HRP, "invalid share prefix");
    Ok(checked)
}

pub fn looks_like_share(value: &[u8]) -> bool {
    value.len() == 76 && value[..6].eq_ignore_ascii_case(b"sblsh1") && parse(value).is_ok()
}

pub(crate) fn decode(line: &[u8], id: &[u8], q: Quorum, seen: &[u8], row: &mut [u8]) -> Result<u8> {
    let checked = parse(line)?;
    let mut raw = Locked::new(SIZE)?;
    let mut bytes = checked.byte_iter();
    for dst in raw.iter_mut() {
        *dst = bytes.next().ok_or_else(|| anyhow!("truncated share"))?;
    }
    ensure!(bytes.next().is_none(), "oversize share");
    ensure!(raw[0] == 2, "invalid share version");
    ensure!(raw[1..5] == id[..4], "share vault ID mismatch");
    ensure!((raw[5], raw[6]) == (q.k, q.n), "share policy mismatch");
    q.check(raw[7], seen)?;
    row.copy_from_slice(&raw[8..]);
    Ok(raw[7])
}

#[cfg(test)]
mod tests {
    use super::*;
    use bech32::Bech32;

    #[test]
    fn strict_share_metadata_before_copy() {
        let q = Quorum::new(2, 3).unwrap();
        let id = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut raw = [0x42; SIZE];
        raw[..8].copy_from_slice(&[2, 1, 2, 3, 4, 2, 3, 1]);
        let valid = bech32::encode::<Bech32m>(HRP, &raw).unwrap();
        let mut row = [0; 32];
        assert_eq!(decode(valid.as_bytes(), &id, q, &[], &mut row).unwrap(), 1);
        assert_eq!(row, [0x42; 32]);
        let mut rejected = vec![
            bech32::encode::<Bech32>(HRP, &raw).unwrap(),
            bech32::encode::<Bech32m>(Hrp::parse("other").unwrap(), &raw).unwrap(),
            valid.replacen('s', "S", 1),
        ];
        for (index, value) in [(0, 1), (1, 9), (5, 1), (6, 4), (7, 0), (7, 4), (7, 255)] {
            let mut altered = raw;
            altered[index] = value;
            rejected.push(bech32::encode::<Bech32m>(HRP, &altered).unwrap());
        }
        for text in rejected {
            row.fill(0);
            assert!(decode(text.as_bytes(), &id, q, &[], &mut row).is_err());
            assert_eq!(row, [0; 32]);
        }
        assert!(decode(valid.to_uppercase().as_bytes(), &id, q, &[1], &mut row).is_err());
        assert!(decode(&[0xff; 76], &id, q, &[], &mut row).is_err());
    }
}
