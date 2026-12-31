//! Whether a file has an access control list.

use std::fs;

/// Whether the open file or folder `f` has an access control list, which
/// can let another account read or change it whatever its mode; one that
/// cannot be read is an error, never taken for none. `acl_get_fd` is
/// declared directly, from the macOS SDK's `sys/acl.h`.
#[cfg(target_os = "macos")]
pub fn has_acl(f: &fs::File) -> Result<bool, String> {
    use std::os::unix::io::AsRawFd;
    acl_of(f.as_raw_fd())
}

/// [`has_acl`] for the descriptor `fd`, which need not be open: one that is
/// not is an error, as `acl_get_fd` says.
#[cfg(target_os = "macos")]
pub fn acl_of(fd: i32) -> Result<bool, String> {
    unsafe extern "C" {
        fn acl_get_fd(fd: i32) -> *mut std::ffi::c_void;
        fn acl_free(obj: *mut std::ffi::c_void) -> i32;
    }
    // SAFETY: any descriptor may be asked about; one not open is refused.
    let acl = unsafe { acl_get_fd(fd) };
    if acl.is_null() {
        return no_list(std::io::Error::last_os_error());
    }
    // SAFETY: `acl` is the non-null pointer `acl_get_fd` returned, freed once.
    unsafe { acl_free(acl) };
    Ok(true)
}

/// What a null from `acl_get_fd` says, by why it failed: no list only for
/// `ENOENT`, which is how it says there is none.
#[cfg(target_os = "macos")]
fn no_list(why: std::io::Error) -> Result<bool, String> {
    match why.raw_os_error() {
        Some(libc::ENOENT) => Ok(false),
        _ => Err(format!("its access control list cannot be read: {why}")),
    }
}

/// Off macOS no list is read.
#[cfg(not(target_os = "macos"))]
pub fn has_acl(_f: &fs::File) -> Result<bool, String> {
    Ok(false)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// A null from `acl_get_fd` is no list only where it says so;
    /// any other failure is refused, never taken for none, a descriptor
    /// that is not open among them.
    #[test]
    fn an_access_control_list_that_cannot_be_read_is_never_taken_for_none() {
        assert_eq!(no_list(std::io::Error::from_raw_os_error(libc::ENOENT)), Ok(false));
        for errno in [libc::EBADF, libc::EACCES, libc::ENOMEM, libc::EINVAL] {
            let e = no_list(std::io::Error::from_raw_os_error(errno)).unwrap_err();
            assert!(e.starts_with("its access control list cannot be read"), "{errno}: {e}");
        }
        let e = acl_of(0x3fff_ffff).unwrap_err();
        assert!(e.starts_with("its access control list cannot be read: Bad file descriptor"), "{e}");
    }
}
