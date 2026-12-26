#![no_std]

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BpfEvent {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub tgid: u32,
    pub uid: u32,
    pub gid: u32,
    pub cgroup_id: u64,
    pub socket_cookie: u64,
    pub family: u16, // AF_INET=2, AF_INET6=10
    pub protocol: u8,
    pub hook: u8, // 0=connect4,1=connect6,2=sendmsg4,3=sendmsg6
    pub dst_ip4: u32,
    pub dst_ip6: [u8; 16],
    pub dst_port: u16,
    pub comm: [u8; 16],
    pub lost: u64, // ringbuf drops counter snapshot
}

impl BpfEvent {
    pub fn comm_str(&self) -> &str {
        let end = self.comm.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.comm[..end]).unwrap_or("")
    }
}
