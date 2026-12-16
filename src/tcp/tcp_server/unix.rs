use crate::config::PathPermissions;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::UnixListener;

type Policy = Option<PathPermissions<u32>>;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Node(u64, u64);

impl Node {
    fn at(path: &Path) -> io::Result<Option<Self>> {
        match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_socket() => Ok(Some(Self(m.dev(), m.ino()))),
            Ok(_) => Err(conflict(path)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn remove(self, path: &Path) {
        if self.check(path).unwrap_or(false) {
            let _ = fs::remove_file(path);
        }
    }

    fn check(self, path: &Path) -> io::Result<bool> {
        match Self::at(path)? {
            Some(current) if current != self => Err(conflict(path)),
            current => Ok(current.is_some()),
        }
    }
}

fn conflict(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "Unix listener path is occupied or replaced: {}",
            path.display()
        ),
    )
}

pub(super) fn filesystem(path: &Path) -> bool {
    !matches!(path.as_os_str().as_encoded_bytes().first(), None | Some(0))
}

pub(super) fn key(path: &Path) -> io::Result<PathBuf> {
    // Only resolves parent aliases. Missing directories fail at activation as before.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(|| conflict(path))?;
    Ok(parent.canonicalize()?.join(name))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod diag;

fn appears_stale(path: &Path) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return diag::appears_stale(path).unwrap_or(false);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = path;
        false
    }
}

pub(super) struct Bound {
    pub(super) listener: UnixListener,
    path: PathBuf,
    node: Option<Node>,
    policy: Policy,
}

impl Drop for Bound {
    fn drop(&mut self) {
        if let Some(node) = self.node {
            node.remove(&self.path);
        }
    }
}

#[derive(Default)]
pub(super) struct Listeners {
    bound: HashMap<PathBuf, Arc<Bound>>,
    replacements: Mutex<Vec<Replacement>>,
}

impl Listeners {
    pub(super) fn inherit(
        &mut self,
        previous: &Self,
        path: &Path,
        canonical: Option<&Path>,
    ) -> io::Result<()> {
        let existing = previous.bound.get(path).or_else(|| {
            previous
                .bound
                .values()
                .find(|bound| canonical.is_some_and(|c| bound.path == c) || bound.path == path)
        });
        if let Some(bound) = existing {
            if Some(bound.path.as_path()) != canonical {
                return Err(conflict(path));
            }
            if let Some(node) = bound.node {
                node.check(path)?;
            }
            self.bound.insert(path.to_owned(), bound.clone());
        } else if let Ok(Some(node)) = Node::at(path)
            && previous
                .bound
                .values()
                .any(|bound| bound.node == Some(node))
        {
            // A renamed directory or second hard link can make rollback to the
            // previous pathname impossible. Reject before retiring the workers.
            return Err(conflict(path));
        }
        Ok(())
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        for (path, bound) in &self.bound {
            if let Some(node) = bound.node
                && (!node.check(path)? || !node.check(&bound.path)?)
            {
                return Err(conflict(path));
            }
        }
        Ok(())
    }

    pub(super) fn bind(&mut self, path: &Path, policy: Policy) -> io::Result<Arc<Bound>> {
        self.bind_inner(path, policy)
            .map_err(|e| io::Error::new(e.kind(), format!("Unix listener {}: {e}", path.display())))
    }

    fn bind_inner(&mut self, path: &Path, policy: Policy) -> io::Result<Arc<Bound>> {
        let address = socket2::SockAddr::unix(path)?;
        // Linux abstract and unnamed sockets have no filesystem node to retain.
        if !filesystem(path) {
            return Ok(Arc::new(Bound {
                listener: crate::socket_util::new_unix_listener(path, 4096, || Ok(()))?,
                path: path.into(),
                node: None,
                policy: None,
            }));
        }
        let canonical = key(path)?;
        let mut replace = None;
        if let Some(bound) = self.bound.get(path) {
            if bound.path != canonical {
                return Err(conflict(path));
            }
            if let Some(node) = bound.node
                && node.check(path)?
            {
                if policy == bound.policy {
                    return Ok(bound.clone());
                }
                replace = Some(node);
            } else if self
                .replacements
                .get_mut()
                .iter()
                .any(|r| r.path == canonical)
            {
                // Rebinding a lost candidate would invalidate its rollback record.
                return Err(conflict(path));
            }
        } else if let Some(node) = Node::at(path)? {
            // A prior process can leave a socket behind. A live or inaccessible
            // listener must not be unlinked.
            let probe = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
            probe.set_nonblocking(true)?;
            match probe.connect(&address) {
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused && appears_stale(path) => {
                    if node.check(path)? {
                        fs::remove_file(path)?;
                    }
                }
                _ => return Err(conflict(path)),
            }
        }

        let (listener, node) = if policy.is_some() || replace.is_some() {
            // A fresh accept queue separates clients admitted by different access policies.
            let stage = Stage::new(path)?;
            let mut staged = None;
            let socket = stage.socket();
            socket2::SockAddr::unix(&socket).map_err(|error| io::Error::new(error.kind(),
                format!("Unix socket staging path does not fit, use a shorter parent directory: {error}")))?;
            let listener = crate::socket_util::new_unix_listener(&socket, 4096, || {
                let node = Node::at(&socket)?.ok_or_else(|| conflict(&socket))?;
                staged = Some(node);
                if let Some(policy) = policy {
                    stage
                        .apply(node, policy)
                        .map_err(|e| io::Error::new(e.kind(), format!("path_permissions: {e}")))?;
                }
                Ok(())
            })?;
            let node = staged.unwrap();
            if !node.check(&socket)? {
                return Err(conflict(&socket));
            }
            if let Some(old) = replace {
                // Keeps the previous inode and its ACL intact through a failed activation.
                let backup = stage.backup();
                fs::hard_link(path, &backup)?;
                if !old.check(&backup)? || !old.check(path)? {
                    return Err(conflict(path));
                }
                fs::rename(&socket, path)?;
                self.replacements.get_mut().push(Replacement {
                    stage,
                    path: canonical.clone(),
                    old,
                    new: node,
                });
            } else {
                stage.publish(path)?;
            }
            (listener, node)
        } else {
            let listener = crate::socket_util::new_unix_listener(path, 4096, || Ok(()))?;
            let node = Node::at(path)?.ok_or_else(|| conflict(path))?;
            (listener, node)
        };
        let bound = Arc::new(Bound {
            listener,
            path: canonical,
            node: Some(node),
            policy,
        });
        self.bound.insert(path.to_owned(), bound.clone());
        Ok(bound)
    }

    pub(super) fn activate(&self) {
        self.replacements.lock().clear();
    }

    pub(super) fn rollback(&mut self) -> io::Result<()> {
        let mut result = Ok(());
        for replacement in self.replacements.get_mut().drain(..) {
            result = result.and(replacement.restore());
        }
        result
    }
}

struct Replacement {
    stage: Stage,
    path: PathBuf,
    old: Node,
    new: Node,
}

impl Replacement {
    fn restore(self) -> io::Result<()> {
        let backup = self.stage.backup();
        if !self.old.check(&backup)? {
            return Err(conflict(&backup));
        }
        self.new.check(&self.path)?;
        fs::rename(backup, &self.path)
    }
}

// A private directory on the same filesystem isolates permission changes from
// the public socket name and holds the original inode until activation commits.
struct Stage {
    path: PathBuf,
    directory: File,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn pin(directory: libc::c_int, name: &std::ffi::CStr, flags: libc::c_int) -> io::Result<File> {
    use std::os::fd::FromRawFd;
    let fd = unsafe {
        libc::openat(
            directory,
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC | flags,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

impl Stage {
    fn new(path: &Path) -> io::Result<Self> {
        let path = path.with_file_name(format!(".shoes-{:016x}", rand::random::<u64>()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let created = fs::symlink_metadata(&path)?;
        if !created.is_dir() || created.uid() != unsafe { libc::geteuid() } {
            return Err(conflict(&path));
        }
        let directory = Self::open_directory(&path, &created).inspect_err(|_| {
            if fs::symlink_metadata(&path)
                .is_ok_and(|m| (m.dev(), m.ino()) == (created.dev(), created.ino()))
            {
                let _ = fs::remove_dir(&path);
            }
        })?;
        Ok(Self { path, directory })
    }

    fn open_directory(path: &Path, created: &fs::Metadata) -> io::Result<File> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let directory = {
            let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
            pin(libc::AT_FDCWD, &name, libc::O_DIRECTORY)?
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let directory = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        let m = directory.metadata()?;
        if (m.dev(), m.ino()) != (created.dev(), created.ino()) || m.mode() & 0o077 != 0 {
            return Err(conflict(path));
        }
        // A restrictive umask may clear even owner access. Only the private
        // staging directory needs these bits, never the parent or the socket.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if m.mode() & 0o700 != 0o700 {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                format!("/proc/self/fd/{}", directory.as_raw_fd()),
                fs::Permissions::from_mode((m.mode() & 0o7000) | 0o700),
            )?;
        }
        Ok(directory)
    }

    fn child(&self, name: &str) -> PathBuf {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        return PathBuf::from(format!(
            "/proc/self/fd/{}/{name}",
            self.directory.as_raw_fd()
        ));
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        self.path.join(name)
    }

    fn owns_directory(&self) -> bool {
        let Ok(owned) = self.directory.metadata() else {
            return false;
        };
        fs::symlink_metadata(&self.path)
            .is_ok_and(|m| (m.dev(), m.ino()) == (owned.dev(), owned.ino()))
    }

    fn socket(&self) -> PathBuf {
        self.child("socket")
    }

    fn backup(&self) -> PathBuf {
        self.child("previous")
    }

    fn publish(&self, path: &Path) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            // A hard link after chown may require CAP_FOWNER. The rename must
            // still fail if another owner acquired the public name.
            let dest = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
            let status = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    self.directory.as_raw_fd(),
                    c"socket".as_ptr(),
                    libc::AT_FDCWD,
                    dest.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            };
            if status == 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if !matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) {
                return Err(error);
            }
        }
        fs::hard_link(self.socket(), path)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn apply(&self, node: Node, policy: PathPermissions<u32>) -> io::Result<()> {
        use std::os::unix::fs::{PermissionsExt, chown};

        // Pins the filesystem inode, which differs from the listening descriptor's inode.
        let socket = pin(self.directory.as_raw_fd(), c"socket", 0)?;
        let m = socket.metadata()?;
        if !m.file_type().is_socket() || Node(m.dev(), m.ino()) != node {
            return Err(conflict(&self.socket()));
        }
        let pinned = format!("/proc/self/fd/{}", socket.as_raw_fd());
        if let Some(mode) = policy.mode {
            fs::set_permissions(&pinned, fs::Permissions::from_mode(mode.0))?;
        }
        let user = policy.user.filter(|&uid| uid != m.uid());
        let group = policy.group.filter(|&gid| gid != m.gid());
        if user.is_some() || group.is_some() {
            chown(pinned, user, group)?;
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn apply(&self, node: Node, policy: PathPermissions<u32>) -> io::Result<()> {
        let fd = self.directory.as_raw_fd();
        let name = c"socket".as_ptr();
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstatat(fd, name, stat.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let stat = unsafe { stat.assume_init() };
        if (stat.st_mode & libc::S_IFMT) != libc::S_IFSOCK
            || Node(stat.st_dev as u64, stat.st_ino as u64) != node
        {
            return Err(conflict(&self.socket()));
        }
        // Solaris and illumos reject AT_SYMLINK_NOFOLLOW for fchmodat.
        let flags = if cfg!(any(target_os = "solaris", target_os = "illumos")) {
            0
        } else {
            libc::AT_SYMLINK_NOFOLLOW
        };
        if let Some(mode) = policy.mode
            && unsafe { libc::fchmodat(fd, name, mode.0 as libc::mode_t, flags) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let user = policy.user.filter(|&uid| uid != stat.st_uid);
        let group = policy.group.filter(|&gid| gid != stat.st_gid);
        if (user.is_some() || group.is_some())
            && unsafe {
                libc::fchownat(
                    fd,
                    name,
                    user.unwrap_or(u32::MAX),
                    group.unwrap_or(u32::MAX),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        // These private entries may exist even when validation failed before
        // their identities could be recorded. Never follows either entry.
        for name in [c"socket", c"previous"] {
            unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) };
        }
        if self.owns_directory() {
            let _ = fs::remove_dir(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unix_listener_permissions_refuse_replaced_node() {
        let directory = tempfile::tempdir().unwrap();
        let stage = Stage::new(&directory.path().join("proxy.sock")).unwrap();
        let socket = stage.socket();
        let _listener = UnixListener::bind(&socket).unwrap();
        let node = Node::at(&socket).unwrap().unwrap();
        fs::remove_file(&socket).unwrap();
        let target = directory.path().join("other");
        fs::write(&target, b"unrelated").unwrap();
        let mode = fs::metadata(&target).unwrap().mode();
        std::os::unix::fs::symlink(&target, &socket).unwrap();
        let policy = serde_yaml::from_str("mode: '0000'").unwrap();
        assert!(stage.apply(node, policy).is_err());
        assert_eq!(fs::metadata(&target).unwrap().mode(), mode);
        assert!(socket.is_symlink());
    }

    #[tokio::test]
    async fn unix_listener_stage_cleans_unverified_entries_after_backup_race() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("public.sock");
        let _old = UnixListener::bind(&path).unwrap();
        let original = Node::at(&path).unwrap().unwrap();
        let stage = Stage::new(&path).unwrap();
        let _candidate = UnixListener::bind(stage.socket()).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"replacement").unwrap();
        assert_eq!(
            stage.publish(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        fs::hard_link(&path, stage.backup()).unwrap();
        assert!(original.check(&stage.backup()).is_err());
        drop(stage);
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn unix_listener_chown_failure_preserves_original() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("proxy.sock");
        let mut listeners = Listeners::default();
        let original = listeners.bind(&path, None).unwrap();
        let policy = serde_yaml::from_str("user: 0\nmode: '0777'").unwrap();
        let error = listeners.bind(&path, Some(policy)).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(original.node.unwrap().check(&path).unwrap());
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[tokio::test]
    async fn unix_listener_lost_candidate_rejects_retry_and_restores_other_paths() {
        let directory = tempfile::tempdir().unwrap();
        let paths = ["occupied", "lost", "healthy"].map(|name| directory.path().join(name));
        let mut previous = Listeners::default();
        let mut candidate = Listeners::default();
        for path in &paths {
            previous
                .bind(path, Some(serde_yaml::from_str("mode: '0600'").unwrap()))
                .unwrap();
            candidate
                .inherit(&previous, path, key(path).ok().as_deref())
                .unwrap();
            candidate
                .bind(path, Some(serde_yaml::from_str("mode: '0660'").unwrap()))
                .unwrap();
        }
        candidate.verify().unwrap();
        fs::remove_file(&paths[1]).unwrap();
        assert!(candidate.verify().is_err());
        let changed = serde_yaml::from_str("mode: '0660'").unwrap();
        assert!(candidate.bind(&paths[1], Some(changed)).is_err());
        fs::remove_file(&paths[0]).unwrap();
        fs::write(&paths[0], "replacement").unwrap();
        assert!(candidate.rollback().is_err());
        drop(candidate);
        assert_eq!(fs::read_to_string(&paths[0]).unwrap(), "replacement");
        for path in &paths[1..] {
            assert!(previous.bound[path].node.unwrap().check(path).unwrap());
            assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unix_listener_distinguishes_bound_from_stale() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .join(format!("{}.sock", rand::random::<u64>()));
        let owner =
            socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        owner
            .bind(&socket2::SockAddr::unix(&path).unwrap())
            .unwrap();
        let node = Node::at(&path).unwrap().unwrap();
        let mut listeners = Listeners::default();
        assert!(listeners.bind(&path, None).is_err());
        assert!(node.check(&path).unwrap());
        let renamed = directory
            .path()
            .join(format!("{}.sock", rand::random::<u64>()));
        fs::rename(&path, &renamed).unwrap();
        assert!(listeners.bind(&renamed, None).is_err());
        assert!(node.check(&renamed).unwrap());
        drop(owner);
        fs::hard_link(&renamed, &path).unwrap();
        assert!(listeners.bind(&renamed, None).is_err());
        fs::remove_file(&path).unwrap();
        if diag::appears_stale(&renamed) == Some(true) {
            listeners.bind(&renamed, None).unwrap();
        } else {
            assert!(listeners.bind(&renamed, None).is_err());
            assert!(node.check(&renamed).unwrap());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unix_listener_restrictive_umask_keeps_staging_private_and_usable() {
        const CHILD: &str = "SHOES_SOCKET_UMASK_TEST";
        if std::env::var_os(CHILD).is_none() {
            shoes_test_support::isolated::run_isolated(
                "tcp::tcp_server::unix::recovery_tests::unix_listener_restrictive_umask_keeps_staging_private_and_usable",
                CHILD,
                "1",
            );
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("test.sock");
        unsafe { libc::umask(0o777) };
        let mut listeners = Listeners::default();
        let policy = serde_yaml::from_str("mode: '0600'").unwrap();
        listeners.bind(&path, Some(policy)).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
        assert_eq!(unsafe { libc::umask(0o777) }, 0o777);
    }
}
