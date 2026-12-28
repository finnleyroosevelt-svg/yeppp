use crate::config::TunConfig;
use obsidian_common::TunInfo;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use tokio::io::unix::AsyncFd;

pub const TUN_NAME: &str = "obsidian0";
pub const TUN_DEFAULT_MTU: u16 = 1500;

pub struct TunManager {
    pub config: TunConfig,
    pub interface_name: Option<String>,
    pub running: bool,
}

impl TunManager {
    pub fn new(config: TunConfig) -> Self {
        Self {
            config,
            interface_name: None,
            running: false,
        }
    }

    pub fn to_info(&self) -> TunInfo {
        TunInfo {
            enable: self.config.enable,
            stack: self.config.stack.clone(),
            auto_route: self.config.auto_route,
            auto_redirect: self.config.auto_redirect,
        }
    }
}

/// Async TUN packet device over a file descriptor received from the daemon.
/// Runs in the unprivileged engine process (no CAP_NET_ADMIN).
#[derive(Clone)]
pub struct TunDevice {
    fd: std::sync::Arc<AsyncFd<OwnedFd>>,
    mtu: usize,
}

impl TunDevice {
    pub fn from_raw_fd(fd: RawFd, mtu: u16) -> Result<Self, String> {
        // Set nonblocking; AsyncFd requires it.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags < 0 {
                libc::close(fd);
                return Err("fcntl(F_GETFL) failed".into());
            }
            if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                libc::close(fd);
                return Err("fcntl(F_SETFL) failed".into());
            }
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let async_fd = unsafe { AsyncFd::register(owned) }.map_err(|e| e.to_string())?;
        Ok(Self {
            fd: std::sync::Arc::new(async_fd),
            mtu: mtu.max(576) as usize,
        })
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Read one IP packet from the TUN device.
    pub async fn read_packet(&self, buf: &mut [u8]) -> Result<usize, String> {
        loop {
            let mut guard = self.fd.readable().await.map_err(|e| e.to_string())?;
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::read(
                        inner.as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Ok(Err(e)) => return Err(e.to_string()),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write one IP packet to the TUN device.
    pub async fn write_packet(&self, pkt: &[u8]) -> Result<(), String> {
        loop {
            let mut guard = self.fd.writable().await.map_err(|e| e.to_string())?;
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::write(
                        inner.as_raw_fd(),
                        pkt.as_ptr() as *const libc::c_void,
                        pkt.len(),
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else if (n as usize) != pkt.len() {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "short tun write",
                    ))
                } else {
                    Ok(())
                }
            }) {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Ok(Err(e)) => return Err(e.to_string()),
                Err(_would_block) => continue,
            }
        }
    }
}
