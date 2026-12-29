use std::io;

/// Drop all capabilities, set no_new_privs, non-dumpable, parent-death signal.
/// Mirrors obsidian-engine hardening. Returns Ok on success.
pub fn harden_current_process(parent_pid: u32) -> io::Result<()> {
    unsafe {
        if libc::prctl(1, libc::SIGTERM as libc::c_ulong, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::getppid() as u32 != parent_pid {
            return Err(io::Error::new(io::ErrorKind::Other, "parent gone"));
        }
        if libc::prctl(4, 0, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        const PR_CAP_AMBIENT: libc::c_int = 47;
        const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_int = 4;
        let _ = libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
        #[repr(C)]
        struct CapHeader {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct CapData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let header = CapHeader {
            version: 0x2008_0522,
            pid: 0,
        };
        let data = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        let _ = libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr());
        const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
        if libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        // verify
        let mut flat = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        if libc::syscall(
            libc::SYS_capget,
            &header as *const CapHeader,
            flat.as_mut_ptr(),
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if flat
            .iter()
            .any(|d| d.effective != 0 || d.permitted != 0 || d.inheritable != 0)
        {
            return Err(io::Error::new(io::ErrorKind::Other, "caps remain"));
        }
        if libc::geteuid() == 0 {
            return Err(io::Error::new(io::ErrorKind::Other, "refusing root"));
        }
    }
    Ok(())
}

pub fn child_cap_eff_zero(pid: u32) -> bool {
    let path = format!("/proc/{}/status", pid);
    let Ok(s) = std::fs::read_to_string(&path) else {
        return false;
    };
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            let v = rest.trim();
            return v == "0000000000000000";
        }
    }
    false
}
