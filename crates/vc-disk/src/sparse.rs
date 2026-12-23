//! Releasing host file space (hole punching) for discarded ranges.
//!
//! Windows: the file is marked sparse once (`FSCTL_SET_SPARSE`), then
//! `FSCTL_SET_ZERO_DATA` deallocates the range. Linux: `fallocate` with
//! `PUNCH_HOLE | KEEP_SIZE`. Elsewhere, or when the file system refuses,
//! the caller writes zeros instead.

use std::fs::File;

/// Marks `file` sparse so punched holes free disk space (no-op where files
/// are sparse anyway). Returns false if that is not possible.
pub(crate) fn make_sparse(file: &File) -> bool {
    imp::make_sparse(file)
}

/// Deallocates `offset..offset+len`; afterwards the range reads as zeros.
/// Returns false if nothing was done (the caller then writes zeros).
pub(crate) fn punch_hole(file: &File, offset: u64, len: u64) -> bool {
    len == 0 || imp::punch_hole(file, offset, len)
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;

    const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
    const FSCTL_SET_ZERO_DATA: u32 = 0x0009_80C8;

    #[repr(C)]
    struct FileZeroDataInformation {
        file_offset: i64,
        beyond_final_zero: i64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn DeviceIoControl(
            device: *mut c_void,
            code: u32,
            in_buf: *const c_void,
            in_len: u32,
            out_buf: *mut c_void,
            out_len: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
    }

    fn ioctl(file: &File, code: u32, input: *const c_void, len: u32) -> bool {
        let mut returned = 0u32;
        // SAFETY: the handle is valid for the borrow of `file`; the input
        // buffer (if any) outlives the synchronous call; no output buffer.
        unsafe {
            DeviceIoControl(
                file.as_raw_handle() as *mut c_void,
                code,
                input,
                len,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            ) != 0
        }
    }

    pub fn make_sparse(file: &File) -> bool {
        // No input buffer means "set the sparse flag".
        ioctl(file, FSCTL_SET_SPARSE, std::ptr::null(), 0)
    }

    pub fn punch_hole(file: &File, offset: u64, len: u64) -> bool {
        let info = FileZeroDataInformation { file_offset: offset as i64, beyond_final_zero: (offset + len) as i64 };
        ioctl(
            file,
            FSCTL_SET_ZERO_DATA,
            &info as *const _ as *const c_void,
            std::mem::size_of::<FileZeroDataInformation>() as u32,
        )
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::fs::File;
    use std::os::fd::AsRawFd;

    pub fn make_sparse(_file: &File) -> bool {
        true
    }

    pub fn punch_hole(file: &File, offset: u64, len: u64) -> bool {
        // SAFETY: plain syscall on a valid descriptor.
        unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                offset as libc::off_t,
                len as libc::off_t,
            ) == 0
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use std::fs::File;

    pub fn make_sparse(_file: &File) -> bool {
        false
    }

    pub fn punch_hole(_file: &File, _offset: u64, _len: u64) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};

    #[test]
    #[cfg(any(windows, target_os = "linux"))]
    fn punched_range_reads_zeros() {
        let path = std::env::temp_dir().join(format!("vc-sparse-{}.img", uuid::Uuid::new_v4()));
        let mut f = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path).unwrap();
        f.write_all(&vec![0x5A; 1 << 20]).unwrap();
        assert!(make_sparse(&f));
        assert!(punch_hole(&f, 64 << 10, 256 << 10), "the temp file system supports holes");
        let mut buf = vec![0u8; 1 << 20];
        f.seek(SeekFrom::Start(0)).unwrap();
        f.read_exact(&mut buf).unwrap();
        for (i, &b) in buf.iter().enumerate() {
            assert_eq!(b, if (64 << 10..320 << 10).contains(&i) { 0 } else { 0x5A }, "byte {i}");
        }
        drop(f);
        let _ = std::fs::remove_file(&path);
    }
}
