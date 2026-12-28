//! Framed message helpers for the narrow privileged helper socket, including
//! SCM_RIGHTS file descriptor passing on Linux.
//!
//! The protocol is request/response (one outstanding frame per direction), but
//! receive still reads exactly one frame at a time: the 4-byte length prefix is
//! received with ancillary data, then exactly that many body bytes. Any bytes
//! belonging to a following frame stay queued in the socket instead of being
//! discarded.

use std::io;
use std::os::unix::io::RawFd;

/// Maximum helper frame size.
pub const HELPER_MAX_FRAME: usize = 256 * 1024;

fn close_fd(fd: RawFd) {
    if fd >= 0 {
        unsafe {
            libc::close(fd);
        }
    }
}

fn write_all_fd(fd: RawFd, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "helper write zero",
            ));
        }
        data = &data[n as usize..];
    }
    Ok(())
}

/// Receive exactly `buf.len()` bytes without ancillary data.
fn recv_exact(fd: RawFd, buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = unsafe {
            libc::recv(
                fd,
                buf[filled..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - filled,
                0,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "partial helper frame",
            ));
        }
        filled += n as usize;
    }
    Ok(())
}

/// Send one frame on a Unix stream. If `pass_fd` is Some, the descriptor is
/// attached to the first byte of the frame via SCM_RIGHTS.
pub fn send_frame_fd(fd: RawFd, payload: &[u8], pass_fd: Option<RawFd>) -> io::Result<()> {
    if payload.len() > HELPER_MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "helper frame too large",
        ));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);

    match pass_fd {
        None => write_all_fd(fd, &frame),
        Some(pass) => {
            let mut iov = libc::iovec {
                iov_base: frame.as_ptr() as *mut libc::c_void,
                iov_len: frame.len(),
            };
            let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
            let mut cbuf = vec![0u8; space];
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = space;
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                if cmsg.is_null() {
                    return Err(io::Error::other("cmsg space"));
                }
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
                let data = libc::CMSG_DATA(cmsg);
                std::ptr::write_unaligned(data as *mut RawFd, pass);
            }
            loop {
                let n = unsafe { libc::sendmsg(fd, &msg, 0) };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "helper sendmsg zero",
                    ));
                }
                let sent = n as usize;
                if sent < frame.len() {
                    // The first byte (and thus the descriptor) was sent; finish
                    // the remaining frame bytes without ancillary data.
                    write_all_fd(fd, &frame[sent..])?;
                }
                return Ok(());
            }
        }
    }
}

/// Receive the 4-byte length prefix using recvmsg so any SCM_RIGHTS
/// descriptor is collected, then read exactly the declared body length.
fn recv_length_with_fd(fd: RawFd) -> io::Result<(usize, Option<RawFd>)> {
    let mut lenbuf = [0u8; 4];
    let mut filled = 0usize;
    let mut received_fd: Option<RawFd> = None;
    while filled < 4 {
        let mut iov = libc::iovec {
            iov_base: lenbuf[filled..].as_mut_ptr() as *mut libc::c_void,
            iov_len: 4 - filled,
        };
        let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
        let mut cbuf = vec![0u8; space];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = space;
        let n = loop {
            let r = unsafe { libc::recvmsg(fd, &mut msg, 0) };
            if r < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if let Some(f) = received_fd {
                    close_fd(f);
                }
                return Err(err);
            }
            break r as usize;
        };
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            if let Some(f) = received_fd {
                close_fd(f);
            }
            // Drain any descriptors delivered with a truncated control buffer.
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET
                        && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                        && (*cmsg).cmsg_len as usize
                            >= libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize
                    {
                        let rfd: RawFd =
                            std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const RawFd);
                        close_fd(rfd);
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "helper control message truncated",
            ));
        }
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET
                    && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                    && (*cmsg).cmsg_len as usize
                        >= libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize
                {
                    let rfd: RawFd =
                        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const RawFd);
                    if rfd >= 0 && received_fd.is_none() {
                        received_fd = Some(rfd);
                    } else if rfd >= 0 {
                        close_fd(rfd);
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        if n == 0 {
            if let Some(f) = received_fd {
                close_fd(f);
            }
            if filled == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "helper closed",
                ));
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "partial helper frame",
            ));
        }
        filled += n;
    }
    let len = u32::from_be_bytes(lenbuf) as usize;
    if len > HELPER_MAX_FRAME {
        if let Some(f) = received_fd {
            close_fd(f);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "helper frame too large",
        ));
    }
    Ok((len, received_fd))
}

/// Receive one frame from a blocking Unix stream. Returns the payload and an
/// optional descriptor received via SCM_RIGHTS.
pub fn recv_frame_fd(fd: RawFd) -> io::Result<(Vec<u8>, Option<RawFd>)> {
    let (len, received_fd) = recv_length_with_fd(fd)?;
    let mut payload = vec![0u8; len];
    if let Err(e) = recv_exact(fd, &mut payload) {
        if let Some(f) = received_fd {
            close_fd(f);
        }
        return Err(e);
    }
    Ok((payload, received_fd))
}
