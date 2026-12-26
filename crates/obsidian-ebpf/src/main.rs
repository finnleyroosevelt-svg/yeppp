#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{cgroup_socket, map},
    maps::{PerCpuArray, RingBuf},
    programs::SocketAddrV4,
    EbpfContext,
};
use core::mem;
use obsidian_ebpf_common::BpfEvent;

#[map]
static mut RINGBUF: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[map]
static mut DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn fill_common(ctx: &impl EbpfContext, ev: &mut BpfEvent, hook: u8) {
    ev.timestamp_ns = ctx.time();
    let pid_tgid = (ctx as *const _ as *const u64).read(); // placeholder; real uses bpf_get_current_pid_tgid
    // Use aya helpers instead:
    let pt = unsafe { aya_ebpf::helpers::bpf_get_current_pid_tgid() };
    ev.pid = (pt & 0xFFFFFFFF) as u32;
    ev.tgid = (pt >> 32) as u32;
    let uid_gid = unsafe { aya_ebpf::helpers::bpf_get_current_uid_gid() };
    ev.uid = (uid_gid & 0xFFFFFFFF) as u32;
    ev.gid = (uid_gid >> 32) as u32;
    ev.cgroup_id = unsafe { aya_ebpf::helpers::bpf_get_current_cgroup_id() };
    ev.hook = hook;
    // comm
    let _ = unsafe { aya_ebpf::helpers::bpf_get_current_comm(&mut ev.comm) };
    let cookie = unsafe { aya_ebpf::helpers::bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };
    ev.socket_cookie = cookie;
}

#[cgroup_socket(connect4)]
pub fn connect4(ctx: SocketAddrV4) -> i32 {
    observe(&ctx, 0, 2);
    1
}

#[cgroup_socket(connect6)]
pub fn connect6(ctx: SocketAddrV6) -> i32 {
    observe6(&ctx, 1, 10);
    1
}

#[cgroup_socket(sendmsg4)]
pub fn sendmsg4(ctx: SocketAddrV4) -> i32 {
    observe(&ctx, 2, 2);
    1
}

#[cgroup_socket(sendmsg6)]
pub fn sendmsg6(ctx: SocketAddrV6) -> i32 {
    observe6(&ctx, 3, 10);
    1
}

use aya_ebpf::programs::SocketAddrV6;

#[inline(always)]
fn observe(ctx: &SocketAddrV4, hook: u8, _family: u16) {
    if let Some(mut entry) = unsafe { RINGBUF.reserve::<BpfEvent>(0) } {
        let ev = entry.as_mut_ptr();
        unsafe {
            (*ev).timestamp_ns = aya_ebpf::helpers::bpf_ktime_get_ns();
            let pt = aya_ebpf::helpers::bpf_get_current_pid_tgid();
            (*ev).pid = (pt & 0xFFFFFFFF) as u32;
            (*ev).tgid = (pt >> 32) as u32;
            let ug = aya_ebpf::helpers::bpf_get_current_uid_gid();
            (*ev).uid = (ug & 0xFFFFFFFF) as u32;
            (*ev).gid = (ug >> 32) as u32;
            (*ev).cgroup_id = aya_ebpf::helpers::bpf_get_current_cgroup_id();
            (*ev).hook = hook;
            (*ev).family = 2;
            (*ev).protocol = 6; // best-effort; refined in userspace
            (*ev).dst_ip4 = ctx.user_ip().to_be(); // network order
            (*ev).dst_port = ctx.user_port().to_be();
            let _ = aya_ebpf::helpers::bpf_get_current_comm(&mut (*ev).comm);
            (*ev).socket_cookie = aya_ebpf::helpers::bpf_get_socket_cookie(ctx.as_ptr() as *mut _);
        }
        entry.submit(0);
    } else {
        // record drop
        if let Some(d) = unsafe { DROPS.get_ptr_mut(0) } {
            unsafe { *d += 1; }
        }
    }
}

#[inline(always)]
fn observe6(ctx: &SocketAddrV6, hook: u8, _family: u16) {
    if let Some(mut entry) = unsafe { RINGBUF.reserve::<BpfEvent>(0) } {
        let ev = entry.as_mut_ptr();
        unsafe {
            (*ev).timestamp_ns = aya_ebpf::helpers::bpf_ktime_get_ns();
            let pt = aya_ebpf::helpers::bpf_get_current_pid_tgid();
            (*ev).pid = (pt & 0xFFFFFFFF) as u32;
            (*ev).tgid = (pt >> 32) as u32;
            let ug = aya_ebpf::helpers::bpf_get_current_uid_gid();
            (*ev).uid = (ug & 0xFFFFFFFF) as u32;
            (*ev).gid = (ug >> 32) as u32;
            (*ev).cgroup_id = aya_ebpf::helpers::bpf_get_current_cgroup_id();
            (*ev).hook = hook;
            (*ev).family = 10;
            (*ev).protocol = 6;
            let ip = ctx.user_ip();
            (*ev).dst_ip6 = ip.octets();
            (*ev).dst_port = ctx.user_port().to_be();
            let _ = aya_ebpf::helpers::bpf_get_current_comm(&mut (*ev).comm);
            (*ev).socket_cookie = aya_ebpf::helpers::bpf_get_socket_cookie(ctx.as_ptr() as *mut _);
        }
        entry.submit(0);
    } else if let Some(d) = unsafe { DROPS.get_ptr_mut(0) } {
        unsafe { *d += 1; }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
