//! A trusted parent directory is still required. Validate the opened inode,
//! never just a path checked before open.
use anyhow::{ensure, Result};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub fn directory(root: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(root)?;
    ensure!(
        meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0,
        "vault directory must be owned by you, not linked or writable by others"
    );
    Ok(())
}

pub fn open(path: &Path, opts: &mut OpenOptions) -> Result<File> {
    let file = opts
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o077 == 0,
        "expected a private, unlinked regular file owned by you (mode 0600)"
    );
    Ok(file)
}
