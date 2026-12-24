use std::fs::{Metadata, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

pub(crate) const fn nofollow(flags: i32) -> i32 {
    libc::O_NOFOLLOW | flags
}

pub(crate) fn options(flags: i32) -> OpenOptions {
    let mut options = OpenOptions::new();
    options.mode(0o600).custom_flags(nofollow(flags));
    options
}

pub(crate) fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[derive(Debug, PartialEq)]
pub(crate) enum Violation {
    Type,
    Owner,
    Mode,
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn open_refuses_links_and_preserves_missing_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let mut read = options(libc::O_NONBLOCK);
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
