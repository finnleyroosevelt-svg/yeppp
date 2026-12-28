use obsidian_common::ObsidianError;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;

static BPF_OBJECT_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/bpf_lsm_tracker.bpf.o"));

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EnfIdent {
    pub dev: u64,
    pub ino: u64,
    pub subvol_id: u64,
    pub generation: u32,
    pub mode: u32,
    pub size: u64,
    pub uuid: [u8; 16],
    pub has_uuid: u8,
    pub has_subvol: u8,
    pub pad: [u8; 6],
}

pub trait BpfEventHandler: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn on_bpf_event(
        &self,
        ev_type: u32,
        pid: u32,
        tgid: u32,
        start_boottime: u64,
        comm: String,
        ident: Option<EnfIdent>,
        dst_addr: u32,
        dst_addr6: [u8; 16],
        dst_port: u16,
        family: u16,
        protocol: u8,
    );
}

type BpfEventCallback = extern "C" fn(
    *mut c_void,
    u32,
    u32,
    u32,
    u64,
    *const c_char,
    *const EnfIdent,
    u32,
    *const u8,
    u16,
    u16,
    u8,
);

extern "C" {
    fn obsidian_bpf_init(
        obj_path: *const c_char,
        pin_dir: *const c_char,
        cgroup_path: *const c_char,
        cb: Option<BpfEventCallback>,
        ctx: *mut c_void,
    ) -> c_int;
    fn obsidian_bpf_run() -> c_int;
    fn obsidian_bpf_stop();
    fn obsidian_bpf_approve(id: *const EnfIdent, expiry_sec: u32, gen: u32) -> c_int;
    fn obsidian_bpf_revoke(id: *const EnfIdent) -> c_int;
    fn obsidian_bpf_loaded() -> c_int;
}

pub struct BpfManager<T: BpfEventHandler + Send + Sync + 'static> {
    thread: Option<JoinHandle<()>>,
    ctx: *mut c_void,
    _marker: std::marker::PhantomData<T>,
}

impl<T: BpfEventHandler + Send + Sync + 'static> BpfManager<T> {
    pub fn start(core: Arc<T>, preferred_obj_path: &str) -> Result<Self, ObsidianError> {
        let obj_path = if Path::new(preferred_obj_path).exists() {
            preferred_obj_path.to_string()
        } else {
            let dir = Path::new("/var/lib/obsidian");
            std::fs::create_dir_all(dir).map_err(ObsidianError::Io)?;
            let path = dir.join("bpf_lsm_tracker.bpf.o");
            std::fs::write(&path, BPF_OBJECT_BYTES).map_err(ObsidianError::Io)?;
            path.to_string_lossy().to_string()
        };

        let ctx = Box::into_raw(Box::new(core)) as *mut c_void;
        let c_obj = CString::new(obj_path)
            .map_err(|_| ObsidianError::InvalidArgument("bpf object path".into()))?;
        let c_pin = CString::new("/sys/fs/bpf/obsidian/v1").unwrap();
        let c_cg = CString::new("/sys/fs/cgroup/obsidian").unwrap();

        let rc = unsafe {
            obsidian_bpf_init(
                c_obj.as_ptr(),
                c_pin.as_ptr(),
                c_cg.as_ptr(),
                Some(event_callback::<T>),
                ctx,
            )
        };
        if rc != 0 {
            unsafe { drop(Box::from_raw(ctx as *mut Arc<T>)) };
            return Err(ObsidianError::Internal("bpf init failed".into()));
        }

        let thread = std::thread::spawn(|| {
            let _ = unsafe { obsidian_bpf_run() };
        });

        Ok(Self {
            thread: Some(thread),
            ctx,
            _marker: std::marker::PhantomData,
        })
    }

    pub fn approve(&self, ident: &EnfIdent, expiry_sec: u32, gen: u32) -> i32 {
        unsafe { obsidian_bpf_approve(ident, expiry_sec, gen) }
    }

    pub fn revoke(&self, ident: &EnfIdent) -> i32 {
        unsafe { obsidian_bpf_revoke(ident) }
    }

    pub fn loaded(&self) -> bool {
        unsafe { obsidian_bpf_loaded() != 0 }
    }
}

impl<T: BpfEventHandler + Send + Sync + 'static> Drop for BpfManager<T> {
    fn drop(&mut self) {
        unsafe { obsidian_bpf_stop() };
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if !self.ctx.is_null() {
            unsafe { drop(Box::from_raw(self.ctx as *mut Arc<T>)) };
            self.ctx = std::ptr::null_mut();
        }
    }
}

// Raw pointers are Send/Sync for this use case.
unsafe impl<T: BpfEventHandler + Send + Sync + 'static> Send for BpfManager<T> {}
unsafe impl<T: BpfEventHandler + Send + Sync + 'static> Sync for BpfManager<T> {}

extern "C" fn event_callback<T: BpfEventHandler + Send + Sync + 'static>(
    ctx: *mut c_void,
    ev_type: u32,
    pid: u32,
    tgid: u32,
    start_boottime: u64,
    comm: *const c_char,
    ident: *const EnfIdent,
    dst_addr: u32,
    dst_addr6: *const u8,
    dst_port: u16,
    family: u16,
    protocol: u8,
) {
    if ctx.is_null() {
        return;
    }
    let arc = unsafe { &*(ctx as *const Arc<T>) };
    let core: &T = arc.as_ref();
    let comm_str = if comm.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(comm).to_string_lossy().into_owned() }
    };
    let ident = if ident.is_null() {
        None
    } else {
        Some(unsafe { *ident })
    };
    let mut addr6 = [0u8; 16];
    if !dst_addr6.is_null() {
        unsafe { std::ptr::copy_nonoverlapping(dst_addr6, addr6.as_mut_ptr(), 16) };
    }
    core.on_bpf_event(
        ev_type,
        pid,
        tgid,
        start_boottime,
        comm_str,
        ident,
        dst_addr,
        addr6,
        dst_port,
        family,
        protocol,
    );
}
