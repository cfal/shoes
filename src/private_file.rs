use std::fs::OpenOptions;
#[cfg(unix)]
use std::{
    fs::Metadata,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

#[cfg_attr(not(unix), allow(unused_mut, unused_variables))]
pub(crate) fn options(nonblocking: bool) -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | if nonblocking { libc::O_NONBLOCK } else { 0 });
    options
}

#[cfg(unix)]
pub(crate) fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
#[derive(Debug, PartialEq)]
pub(crate) enum Violation {
    Type,
    Owner,
    Mode,
}

#[cfg(unix)]
pub(crate) fn check_regular(
    metadata: &Metadata,
    uid: u32,
    forbidden: u32,
) -> Result<(), Violation> {
    if !metadata.is_file() {
        return Err(Violation::Type);
    }
    check_access(metadata, Some(uid), forbidden)
}

#[cfg(unix)]
pub(crate) fn check_access(
    metadata: &Metadata,
    uid: Option<u32>,
    forbidden: u32,
) -> Result<(), Violation> {
    if uid.is_some_and(|uid| metadata.uid() != uid) {
        return Err(Violation::Owner);
    }
    if metadata.mode() & forbidden != 0 {
        return Err(Violation::Mode);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn open_refuses_links_and_preserves_missing_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let mut read = options(true);
        read.read(true);
        assert_eq!(
            read.open(&path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        symlink(dir.path(), &path).unwrap();
        assert_eq!(
            read.open(path).unwrap_err().raw_os_error(),
            Some(libc::ELOOP)
        );
    }

    #[test]
    fn checks_distinguish_file_and_access_policies() {
        let dir = tempfile::tempdir().unwrap();
        let directory = std::fs::File::open(dir.path()).unwrap().metadata().unwrap();
        assert_eq!(
            check_regular(&directory, directory.uid(), 0),
            Err(Violation::Type)
        );
        let file = tempfile::tempfile().unwrap();
        file.set_permissions(std::fs::Permissions::from_mode(0o644))
            .unwrap();
        let meta = file.metadata().unwrap();
        assert_eq!(check_regular(&meta, meta.uid(), 0o7022), Ok(()));
        assert_eq!(
            check_regular(&meta, meta.uid(), 0o077),
            Err(Violation::Mode)
        );
        assert_eq!(check_access(&meta, None, 0o077), Err(Violation::Mode));
        assert_eq!(
            check_access(&meta, Some(meta.uid().wrapping_add(1)), 0),
            Err(Violation::Owner)
        );
    }
}
