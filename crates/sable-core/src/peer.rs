//! Capture a process reference before reading any request. Numeric PIDs can
//! be reused and kill(pid, 0) succeeds for an unreaped zombie.
use anyhow::{ensure, Result};
use std::{
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::Arc,
};
#[derive(Clone)]
pub struct Peer {
    pub(crate) pid: i32,
    handle: Arc<OwnedFd>,
}

impl Peer {
    pub(crate) fn watch(pid: i32) -> Result<Self> {
        ensure!(pid > 0, "invalid peer PID");
        #[cfg(target_os = "linux")]
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
        #[cfg(target_os = "macos")]
        let raw = unsafe { libc::kqueue() };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // Both syscalls return a fresh descriptor owned by this process.
        let handle = unsafe { OwnedFd::from_raw_fd(raw) };
        #[cfg(target_os = "macos")]
        {
            let change = libc::kevent {
                ident: pid as _,
                filter: libc::EVFILT_PROC,
                flags: libc::EV_ADD,
                fflags: libc::NOTE_EXIT,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            unsafe {
                ensure!(
                    libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) == 0,
                    "cannot secure watcher"
                );
                ensure!(
                    libc::kevent(raw, &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) == 0,
                    "peer unavailable"
                );
            }
        }
        let peer = Self {
            pid,
            handle: Arc::new(handle),
        };
        ensure!(peer.alive(), "peer exited");
        Ok(peer)
    }
    pub fn alive(&self) -> bool {
        // Do not consume exit notifications. A ready descriptor or an
        // unexpected polling error invalidates this process reference.
        let mut fd = libc::pollfd {
            fd: self.handle.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut fd, 1, 0) == 0 }
    }
}

#[test]
fn exit_detected_before_wait() -> Result<()> {
    let mut child = std::process::Command::new("sleep").arg("20").spawn()?;
    let peer = Peer::watch(child.id() as i32)?;
    child.kill()?;
    for _ in 0..100 {
        if !peer.alive() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let exited = !peer.alive();
    child.wait()?;
    assert!(exited && !peer.alive());
    Ok(())
}
