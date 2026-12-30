use std::io;

/// Drop all capabilities, set no_new_privs, non-dumpable, parent-death signal.
/// The adapter itself is started by the daemon with cleared capabilities; this
/// is defense in depth and refuses to run when started as root.
pub fn harden_current_process(parent_pid: u32) -> io::Result<()> {
    unsafe {
        if libc::prctl(1, libc::SIGTERM as libc::c_ulong, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::getppid() as u32 != parent_pid {
            return Err(io::Error::other("parent gone"));
        }
        if libc::prctl(4, 0, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::prctl(47, 4, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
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
        if libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::prctl(38, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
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
            return Err(io::Error::other("caps remain"));
        }
        if libc::geteuid() == 0 {
            return Err(io::Error::other("refusing root"));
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
