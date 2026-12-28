use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let bpf_src = manifest_dir.join("bpf/bpf_lsm_tracker.bpf.c");
    let bpf_header_dir = manifest_dir.join("bpf");
    let loader_src = manifest_dir.join("c/bpf_lsm_loader.c");
    let vmlinux_h = out_dir.join("vmlinux.h");

    // Generate vmlinux.h when the host kernel exposes BTF.
    if std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        let output = Command::new("bpftool")
            .args([
                "btf",
                "dump",
                "file",
                "/sys/kernel/btf/vmlinux",
                "format",
                "c",
            ])
            .output()
            .expect("failed to run bpftool");
        assert!(
            output.status.success(),
            "bpftool failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::write(&vmlinux_h, output.stdout).expect("failed to write vmlinux.h");
    } else {
        // Fall back to an empty header so builds can proceed in environments
        // without kernel BTF; the BPF object will not be usable there.
        std::fs::write(&vmlinux_h, "").expect("failed to write vmlinux.h");
    }

    let bpf_obj = out_dir.join("bpf_lsm_tracker.bpf.o");
    let status = Command::new("clang")
        .args([
            "-g",
            "-O2",
            "-target",
            "bpf",
            "-D__TARGET_ARCH_x86",
            "-I",
            out_dir.to_str().unwrap(),
            "-I",
            bpf_header_dir.to_str().unwrap(),
            "-c",
            bpf_src.to_str().unwrap(),
            "-o",
            bpf_obj.to_str().unwrap(),
        ])
        .status()
        .expect("failed to run clang");
    assert!(status.success(), "clang BPF build failed");

    cc::Build::new()
        .file(loader_src.to_str().unwrap())
        .include(bpf_header_dir.to_str().unwrap())
        .include(out_dir.to_str().unwrap())
        .define("OBSIDIAN_BPF_LIBRARY", "1")
        .compile("obsidian_bpf");

    println!("cargo:rustc-link-lib=bpf");
    println!("cargo:rustc-link-lib=elf");
    println!("cargo:rustc-link-lib=z");
    println!("cargo:rerun-if-changed={}", bpf_src.display());
    println!("cargo:rerun-if-changed={}", loader_src.display());
    println!(
        "cargo:rerun-if-changed={}",
        bpf_header_dir.join("enforcement_event.h").display()
    );
}
