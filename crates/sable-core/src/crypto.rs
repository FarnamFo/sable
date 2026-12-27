use anyhow::{ensure, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use std::ops::{Deref, DerefMut};
use zeroize::{Zeroize, Zeroizing};

// Lock only whole interior pages so unlocking one allocation cannot unlock another.
pub struct Locked {
    bytes: Zeroizing<Vec<u8>>,
    offset: usize,
    size: usize,
}
impl Locked {
    pub fn new(size: usize) -> Result<Self> {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        ensure!(page > 0, "unknown page size");
        let page = page as usize;
        let bytes = Zeroizing::new(vec![0; size + 2 * page]);
        let offset = bytes.as_ptr().align_offset(page);
        let data = Self {
            bytes,
            offset,
            size,
        };
        if unsafe { libc::mlock(data.as_ptr().cast(), size) } != 0 {
            let error = std::io::Error::last_os_error();
            // No sensitive data has been written yet.
            return Err(error.into());
        }
        Ok(data)
    }
}
impl Deref for Locked {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[self.offset..][..self.size]
    }
}
impl DerefMut for Locked {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[self.offset..][..self.size]
    }
}
impl Drop for Locked {
    fn drop(&mut self) {
        self[..].zeroize();
        unsafe {
            libc::munlock(self.as_ptr().cast(), self.size);
        }
    }
}

pub fn argon(pass: &[u8], salt: &[u8]) -> Result<Locked> {
    let mut master = Locked::new(32)?;
    let kdf = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(65536, 3, 1, None).unwrap(),
    );
    // The convenience method allocates its own scratch blocks without a wipe.
    let mut scratch = Zeroizing::new(vec![argon2::Block::default(); kdf.params().block_count()]);
    kdf.hash_password_into_with_memory(pass, salt, &mut master, &mut scratch[..])
        .map_err(|_| anyhow::anyhow!("key derivation failed"))?;
    Ok(master)
}
pub fn derive(pass: &[u8], salt: &[u8]) -> Result<Locked> {
    let master = argon(pass, salt)?;
    let hk = Hkdf::<sha2::Sha256>::new(None, &master);
    let mut keys = Locked::new(64)?;
    hk.expand(b"sable/v1/vault", &mut keys[..32]).unwrap();
    hk.expand(b"sable/v1/audit", &mut keys[32..]).unwrap();
    Ok(keys)
}

pub fn subkeys(root: &[u8]) -> Result<Locked> {
    let hk = Hkdf::<sha2::Sha256>::new(None, root);
    let mut keys = Locked::new(64)?;
    hk.expand(b"sable/v2/vault", &mut keys[..32]).unwrap();
    hk.expand(b"sable/v2/audit", &mut keys[32..]).unwrap();
    Ok(keys)
}
