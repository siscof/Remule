// SPDX-License-Identifier: GPL-2.0-or-later
//! The free space of a folder's file system (`CStatistics::GetTempFreeSpace`,
//! `GetIncomingFreeSpace`; `GetAvailableSpaceOn`, OtherFunctions.cpp): what an
//! unprivileged user may still write there.

use std::path::Path;

/// Bytes free for us on the file system holding `path`; `None` when it
/// cannot be told.
#[cfg(unix)]
pub fn free_space(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c` is a valid C string and `st` a place statvfs fills.
    let r = unsafe { libc::statvfs(c.as_ptr(), st.as_mut_ptr()) };
    if r != 0 {
        return None;
    }
    // SAFETY: statvfs succeeded, so it filled `st`.
    let st = unsafe { st.assume_init() };
    #[allow(clippy::unnecessary_cast)]
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

#[cfg(windows)]
pub fn free_space(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut free: u64 = 0;
    // SAFETY: `wide` is NUL-terminated; the other outputs may be null.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free)
}

#[cfg(not(any(unix, windows)))]
pub fn free_space(_: &Path) -> Option<u64> {
    None
}

/// `CAllocateFileTask`: the space of a `size`-byte file reserved at once
/// (`fallocate`; on Windows, the non-sparse file's length set). What was
/// written to it already is left as it is, so it may run beside the
/// download.
pub fn allocate(path: &Path, size: u64) -> std::io::Result<()> {
    let f = std::fs::OpenOptions::new().write(true).open(path)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let len = libc::off_t::try_from(size)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        // SAFETY: a valid open descriptor; posix_fallocate only reserves.
        let r = unsafe { libc::posix_fallocate(f.as_raw_fd(), 0, len) };
        if r == 0 {
            return Ok(());
        }
        // Not supported by the file system: its length at least.
        if r != libc::EINVAL && r != libc::EOPNOTSUPP {
            return Err(std::io::Error::from_raw_os_error(r));
        }
    }
    if f.metadata()?.len() < size {
        f.set_len(size)?;
    }
    Ok(())
}

/// `CreateSparseFile`: on Windows, a new download's file marked sparse
/// (`FSCTL_SET_SPARSE`) and given its whole length, which then takes no
/// room until written. Elsewhere a file is sparse as it is: nothing to do,
/// as in aMule.
#[cfg(windows)]
pub fn make_sparse(path: &Path, size: u64) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    let mut returned: u32 = 0;
    // SAFETY: a valid open handle; FSCTL_SET_SPARSE takes no buffers.
    let ok = unsafe {
        DeviceIoControl(
            f.as_raw_handle(),
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if f.metadata()?.len() < size {
        f.set_len(size)?;
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn make_sparse(_: &Path, _: u64) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_real_folder_has_free_space_and_a_missing_one_none() {
        let tmp = std::env::temp_dir();
        assert!(super::free_space(&tmp).is_some());
        assert_eq!(
            super::free_space(&tmp.join("remuled-no-such-folder-at-all")),
            None
        );
    }

    #[test]
    fn a_file_is_allocated_to_its_size_keeping_its_data() {
        let p = std::env::temp_dir().join(format!("remuled-allocate-{}.part", std::process::id()));
        std::fs::write(&p, b"data").unwrap();
        super::allocate(&p, 1 << 20).unwrap();
        let bytes = std::fs::read(&p).unwrap();
        let _ = std::fs::remove_file(&p);
        assert_eq!(bytes.len(), 1 << 20);
        assert_eq!(&bytes[..4], b"data");
        assert!(bytes[4..].iter().all(|b| *b == 0));
    }
}
