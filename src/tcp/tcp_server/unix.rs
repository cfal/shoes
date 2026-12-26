use crate::config::PathPermissions;
use socket2::{Domain, SockAddr, Socket, Type};
use std::collections::HashMap;
use std::ffi::OsString;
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
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self(metadata.dev(), metadata.ino())
    }

    fn at(path: &Path) -> io::Result<Option<Self>> {
        match path.symlink_metadata() {
            Ok(m) if m.file_type().is_socket() => Ok(Some(Self::from_metadata(&m))),
            Ok(_) => Err(conflict(path)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn require(path: &Path) -> io::Result<Self> {
        Self::at(path)?.ok_or_else(|| conflict(path))
    }

    // A missing name may be rebound or restored. An occupied one must match.
    fn check(self, path: &Path) -> io::Result<bool> {
        match Self::at(path)? {
            Some(current) if current == self => Ok(true),
            Some(_) => Err(conflict(path)),
            None => Ok(false),
        }
    }

    fn require_match(self, path: &Path) -> io::Result<()> {
        if self.check(path)? {
            Ok(())
        } else {
            Err(conflict(path))
        }
    }

    // Retirement leaves a replacement entry alone. Reuse must reject it.
    fn owns(self, path: &Path) -> io::Result<bool> {
        match self.check(path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            result => result,
        }
    }

    fn remove(self, path: &Path) {
        if self.owns(path).unwrap_or(false) {
            let _ = fs::remove_file(path);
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

fn listener_error(path: &Path, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("Unix listener {}: {error}", path.display()),
    )
}

fn is_filesystem_path(path: &Path) -> bool {
    !matches!(path.as_os_str().as_encoded_bytes().first(), None | Some(0))
}

fn listener_key(path: &Path) -> io::Result<PathBuf> {
    if !is_filesystem_path(path) {
        return Ok(path.to_owned());
    }
    // The final component must never follow a symlink.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(|| conflict(path))?;
    Ok(parent.canonicalize()?.join(name))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod diag;

// A refused connection alone cannot distinguish a stale socket from one
// bound before listen. Checking ownership first avoids queuing a probe on it.
fn remove_stale(path: &Path, address: &SockAddr, node: Node) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let stale = diag::appears_stale(path) == Some(true);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let stale = false;
    if !stale {
        return Err(conflict(path));
    }

    let probe = stream_socket()?;
    match probe.connect(address) {
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {}
        _ => return Err(conflict(path)),
    }
    if node.check(path)? {
        fs::remove_file(path)?;
    }
    Ok(())
}

pub(super) struct Bound {
    pub(super) listener: UnixListener,
    canonical: PathBuf,
    node: Option<Node>,
    policy: Policy,
}

impl Bound {
    fn check_destination(&self, path: &Path, canonical: &Path) -> io::Result<()> {
        // Path equality would normalize slashes in abstract names.
        if self.canonical.as_os_str() != canonical.as_os_str() {
            return Err(conflict(path));
        }
        Ok(())
    }

    fn check_policy(&self, path: &Path, policy: Policy) -> io::Result<()> {
        if self.policy != policy {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "changing path_permissions for {} requires a restart",
                    path.display()
                ),
            ));
        }
        Ok(())
    }
}

impl Drop for Bound {
    fn drop(&mut self) {
        if let Some(node) = self.node {
            node.remove(&self.canonical);
        }
    }
}

#[derive(Default)]
pub(super) struct Listeners {
    // Configured spellings are needed for verification. OsString also keeps
    // every byte of an abstract name, including repeated slashes and NULs.
    bound: HashMap<OsString, Arc<Bound>>,
    // A new alias must still point at the destination checked during preparation.
    pending: HashMap<OsString, OsString>,
    retiring: Vec<Retirement>,
}

impl Listeners {
    fn requested_paths<'a>(
        &self,
        paths: impl IntoIterator<Item = (&'a Path, Policy)>,
    ) -> io::Result<HashMap<OsString, (&'a Path, Policy)>> {
        let mut requested = HashMap::new();
        for (path, policy) in paths {
            if path.as_os_str().is_empty() {
                continue;
            }
            // Every spelling must also work on a cold start.
            SockAddr::unix(path).map_err(|e| listener_error(path, e))?;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            if policy.is_some() {
                let socket = Stage::directory_path(path, 0).join("socket");
                Stage::address(&socket).map_err(|e| listener_error(path, e))?;
            }
            // Missing parents on new paths are reported at bind time.
            let canonical = listener_key(path).unwrap_or_else(|_| path.to_owned());
            if let Some(bound) = self.bound.get(path.as_os_str()) {
                bound.check_destination(path, &canonical)?;
            }
            if requested
                .insert(canonical.into_os_string(), (path, policy))
                .is_some()
            {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("duplicate Unix listener at {}", path.display()),
                ));
            }
        }

        Ok(requested)
    }

    pub(super) fn prepare<'a>(
        previous: &Self,
        paths: impl IntoIterator<Item = (&'a Path, Policy)>,
    ) -> io::Result<Self> {
        let mut requested = previous.requested_paths(paths)?;
        let mut next = Self::default();
        for (configured, bound) in &previous.bound {
            if let Some((path, policy)) = requested.remove(bound.canonical.as_os_str()) {
                bound.check_policy(path, policy)?;
                if let Some(node) = bound.node {
                    if listener_key(Path::new(configured))? != bound.canonical {
                        return Err(conflict(&bound.canonical));
                    }
                    node.check(path)?;
                }
                next.bound
                    .insert(path.as_os_str().to_owned(), bound.clone());
            } else if let Some(node) = bound.node
                && node.owns(&bound.canonical)?
            {
                next.retiring.push(Retirement {
                    path: bound.canonical.clone(),
                    node,
                    stage: None,
                });
            }
        }

        for (canonical, (path, _)) in requested {
            if !is_filesystem_path(path) {
                continue;
            }
            // A rename or hard link cannot transfer ownership of a live listener.
            if let Ok(Some(node)) = Node::at(path)
                && previous
                    .bound
                    .values()
                    .any(|bound| bound.node == Some(node))
            {
                return Err(conflict(path));
            }
            next.pending.insert(path.as_os_str().to_owned(), canonical);
        }
        Ok(next)
    }

    pub(super) fn prepare_activation(&mut self) -> io::Result<()> {
        // A failed move can still reject activation and restore earlier moves.
        for retirement in &mut self.retiring {
            retirement.stage().map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("retiring Unix listener {}: {e}", retirement.path.display()),
                )
            })?;
        }
        for (configured, bound) in &self.bound {
            let path = Path::new(configured);
            if let Some(node) = bound.node
                && (!node.check(path)? || !node.check(&bound.canonical)?)
            {
                return Err(conflict(path));
            }
        }
        Ok(())
    }

    pub(super) fn bind(&mut self, path: &Path, policy: Policy) -> io::Result<Arc<Bound>> {
        self.bind_inner(path, policy)
            .map_err(|e| listener_error(path, e))
    }

    fn bind_inner(&mut self, path: &Path, policy: Policy) -> io::Result<Arc<Bound>> {
        let address = SockAddr::unix(path)?;
        let canonical = listener_key(path)?;
        let configured = path.as_os_str();
        if let Some(bound) = self.bound.get(configured) {
            bound.check_destination(path, &canonical)?;
            bound.check_policy(path, policy)?;
            let present = match bound.node {
                Some(node) => node.check(path)?,
                None => true,
            };
            if present {
                return Ok(bound.clone());
            }
        } else if is_filesystem_path(path) {
            if let Some(expected) = self.pending.get(configured)
                && expected != canonical.as_os_str()
            {
                return Err(conflict(path));
            }
            if let Some(node) = Node::at(path)? {
                remove_stale(path, &address, node)?;
            }
        }

        let (listener, node) = match policy {
            Some(policy) => {
                let (listener, node) = Stage::bind(path, policy)?;
                (listener, Some(node))
            }
            None => bind_direct(path, &address)?,
        };
        let bound = Arc::new(Bound {
            listener,
            canonical,
            node,
            policy,
        });
        // An empty address requests an independent kernel autobind each time.
        if !configured.is_empty() {
            self.bound.insert(configured.to_owned(), bound.clone());
        }
        Ok(bound)
    }

    pub(super) fn commit(&mut self) {
        self.pending = HashMap::new();
        self.retiring.clear();
    }

    pub(super) fn rollback(&mut self) -> io::Result<()> {
        // Restores every path even after a conflict and reports the first error.
        let mut result = Ok(());
        for retirement in self.retiring.drain(..) {
            let restored = retirement.restore();
            result = result.and(restored);
        }
        result
    }
}

fn stream_socket() -> io::Result<Socket> {
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn listen(socket: Socket) -> io::Result<UnixListener> {
    socket.listen(4096)?;
    UnixListener::from_std(socket.into())
}

fn bind_direct(path: &Path, address: &SockAddr) -> io::Result<(UnixListener, Option<Node>)> {
    let socket = stream_socket()?;
    socket.bind(address)?;
    if !is_filesystem_path(path) {
        return Ok((listen(socket)?, None));
    }
    let node = Node::require(path)?;
    let listener = listen(socket).inspect_err(|_| node.remove(path))?;
    Ok((listener, Some(node)))
}

struct Retirement {
    path: PathBuf,
    node: Node,
    stage: Option<Stage>,
}

impl Retirement {
    fn stage(&mut self) -> io::Result<()> {
        if self.stage.is_some() || !self.node.owns(&self.path)? {
            return Ok(());
        }
        let stage = Stage::new(&self.path)?;
        if self.node.owns(&self.path)? {
            fs::rename(&self.path, stage.socket())?;
            self.stage = Some(stage);
        }
        Ok(())
    }

    fn restore(self) -> io::Result<()> {
        let Some(stage) = self.stage else {
            return Ok(());
        };
        let socket = stage.socket();
        self.node.require_match(&socket)?;
        if Node::at(&self.path)?.is_some() {
            return Err(conflict(&self.path));
        }
        fs::rename(socket, self.path)
    }
}

// A private directory holds a new socket until its permissions are set,
// or a removed socket until the reload commits.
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

#[cfg(any(target_os = "linux", target_os = "android"))]
fn pinned_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

impl Stage {
    fn directory_path(path: &Path, nonce: u64) -> PathBuf {
        path.with_file_name(format!(".shoes-{nonce:016x}"))
    }

    fn new(path: &Path) -> io::Result<Self> {
        let path = Self::directory_path(path, rand::random());
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let created = fs::symlink_metadata(&path)?;
        if !created.is_dir() || created.uid() != unsafe { libc::geteuid() } {
            return Err(conflict(&path));
        }
        let expected = Node::from_metadata(&created);
        let directory = Self::open_directory(&path, expected)
            .inspect_err(|_| Self::remove_directory(&path, expected))?;
        Ok(Self { path, directory })
    }

    fn open_directory(path: &Path, expected: Node) -> io::Result<File> {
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
        if Node::from_metadata(&m) != expected || m.mode() & 0o077 != 0 {
            return Err(conflict(path));
        }
        // A restrictive umask may clear even owner access. Only the private
        // staging directory needs these bits, never the parent or the socket.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if m.mode() & 0o700 != 0o700 {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                pinned_path(&directory),
                fs::Permissions::from_mode((m.mode() & 0o7000) | 0o700),
            )?;
        }
        Ok(directory)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn socket(&self) -> PathBuf {
        pinned_path(&self.directory).join("socket")
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn socket(&self) -> PathBuf {
        self.path.join("socket")
    }

    fn remove_directory(path: &Path, expected: Node) {
        if path
            .symlink_metadata()
            .is_ok_and(|m| Node::from_metadata(&m) == expected)
        {
            let _ = fs::remove_dir(path);
        }
    }

    fn address(path: &Path) -> io::Result<SockAddr> {
        SockAddr::unix(path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "Unix socket staging path does not fit, use a shorter parent directory: {error}"
                ),
            )
        })
    }

    fn bind(path: &Path, policy: PathPermissions<u32>) -> io::Result<(UnixListener, Node)> {
        let stage = Self::new(path)?;
        let staged = stage.socket();
        let address = Self::address(&staged)?;
        let socket = stream_socket()?;
        socket.bind(&address)?;
        let node = Node::require(&staged)?;
        stage
            .apply(node, policy)
            .map_err(|e| io::Error::new(e.kind(), format!("path_permissions: {e}")))?;
        let listener = listen(socket)?;
        node.require_match(&staged)?;
        stage.publish(path)?;
        Ok((listener, node))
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
        if !m.file_type().is_socket() || Node::from_metadata(&m) != node {
            return Err(conflict(&self.socket()));
        }
        let pinned = pinned_path(&socket);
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
        // A failed bind may have created the socket before recording its identity.
        unsafe { libc::unlinkat(self.directory.as_raw_fd(), c"socket".as_ptr(), 0) };
        if let Ok(owned) = self.directory.metadata() {
            Self::remove_directory(&self.path, Node::from_metadata(&owned));
        }
    }
}

#[cfg(test)]
fn owner_only_policy() -> Policy {
    Some(serde_yaml::from_str("mode: '0600'").unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    #[test]
    fn unix_listener_prepares_space_for_the_staging_socket() {
        let path = (1..256)
            .map(|n| PathBuf::from("a".repeat(n)).join("s"))
            .take_while(|path| SockAddr::unix(path).is_ok())
            .last()
            .unwrap();
        let policy = owner_only_policy();
        let previous = Listeners::default();
        assert!(Listeners::prepare(&previous, [(path.as_path(), None)]).is_ok());
        let error = Listeners::prepare(&previous, [(path.as_path(), policy)])
            .err()
            .unwrap();
        assert!(error.to_string().contains("staging path"), "{error}");
    }

    #[tokio::test]
    async fn unix_listener_permissions_refuse_replaced_node() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let stage = Stage::new(&directory.path().join("proxy.sock"))?;
        let socket = stage.socket();
        let _listener = UnixListener::bind(&socket)?;
        let node = Node::require(&socket)?;
        fs::remove_file(&socket)?;
        let target = directory.path().join("other");
        fs::write(&target, b"unrelated")?;
        let mode = fs::metadata(&target)?.mode();
        std::os::unix::fs::symlink(&target, &socket)?;
        let policy = serde_yaml::from_str("mode: '0000'").unwrap();
        assert!(stage.apply(node, policy).is_err());
        assert_eq!(fs::metadata(&target)?.mode(), mode);
        assert!(socket.is_symlink());
        Ok(())
    }

    #[tokio::test]
    async fn unix_listener_publish_leaves_competing_entry_alone() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("public.sock");
        let stage = Stage::new(&path)?;
        let _candidate = UnixListener::bind(stage.socket())?;
        fs::write(&path, b"replacement")?;
        assert_eq!(
            stage.publish(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(stage);
        assert_eq!(fs::read(&path)?, b"replacement");
        assert_eq!(fs::read_dir(directory.path())?.count(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn unix_listener_chown_failure_cleans_new_socket() -> io::Result<()> {
        if unsafe { libc::geteuid() } == 0 {
            return Ok(());
        }
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("proxy.sock");
        let mut listeners = Listeners::default();
        let policy = serde_yaml::from_str("user: 0\nmode: '0777'").unwrap();
        let error = listeners.bind(&path, Some(policy)).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use shoes_test_support::HANG_LIMIT;

    #[tokio::test]
    async fn unix_listener_retirement_rolls_back_with_queued_client() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let removed = directory.path().join("removed");
        let added = directory.path().join("added");
        let mut previous = Listeners::default();
        let bound = previous.bind(&removed, None)?;
        let original = Node::require(&removed)?;
        let _queued = tokio::net::UnixStream::connect(&removed).await?;
        let mut next = Listeners::prepare(&previous, [(added.as_path(), None)])?;
        next.bind(&added, None)?;
        fs::remove_file(&added)?;
        assert!(next.prepare_activation().is_err());
        assert!(!removed.try_exists()?);
        next.rollback()?;
        original.require_match(&removed)?;
        tokio::time::timeout(HANG_LIMIT, bound.listener.accept()).await??;
        assert_eq!(fs::read_dir(directory.path())?.count(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn unix_listener_collision_does_not_queue_a_client() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("live");
        let owner = std::os::unix::net::UnixListener::bind(&path)?;
        owner.set_nonblocking(true)?;
        assert!(Listeners::default().bind(&path, None).is_err());
        assert_eq!(
            owner.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        Ok(())
    }

    #[tokio::test]
    async fn unix_listener_rollback_restores_other_retirements_after_conflict() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let mut previous = Listeners::default();
        for name in ["first", "second"] {
            previous.bind(&directory.path().join(name), None)?;
        }
        let mut candidate = Listeners::prepare(&previous, [])?;
        candidate.prepare_activation()?;
        let occupied = candidate.retiring[0].path.clone();
        let healthy = candidate.retiring[1].path.clone();
        let original = candidate.retiring[1].node;
        fs::write(&occupied, "replacement")?;
        assert!(candidate.rollback().is_err());
        assert_eq!(fs::read_to_string(occupied)?, "replacement");
        original.require_match(&healthy)?;
        assert_eq!(fs::read_dir(directory.path())?.count(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn unix_listener_retirement_skips_missing_and_foreign_entries() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let [lost, foreign] = ["lost", "foreign"].map(|name| directory.path().join(name));
        let mut previous = Listeners::default();
        previous.bind(&lost, None)?;
        previous.bind(&foreign, None)?;
        let mut candidate = Listeners::prepare(&previous, [])?;
        fs::remove_file(&lost)?;
        fs::remove_file(&foreign)?;
        fs::write(&foreign, "other")?;
        candidate.prepare_activation()?;
        candidate.commit();
        drop(previous);
        assert!(!lost.try_exists()?);
        assert_eq!(fs::read_to_string(foreign)?, "other");
        assert_eq!(fs::read_dir(directory.path())?.count(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn unix_listener_partial_retirement_restores_only_moved_paths() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let mut previous = Listeners::default();
        for name in ["one", "two"] {
            let parent = directory.path().join(name);
            fs::create_dir(&parent)?;
            previous.bind(&parent.join("live"), None)?;
        }
        let mut candidate = Listeners::prepare(&previous, [])?;
        let first = candidate.retiring[0].path.clone();
        let node = candidate.retiring[0].node;
        let second = candidate.retiring[1].path.clone();
        let parent = second.parent().unwrap();
        let moved = directory.path().join("moved");
        fs::rename(parent, &moved)?;
        fs::write(parent, "other")?;
        assert!(candidate.prepare_activation().is_err());
        assert!(!first.try_exists()?);
        candidate.rollback()?;
        node.require_match(&first)?;
        assert_eq!(fs::read_to_string(parent)?, "other");
        assert!(moved.join("live").try_exists()?);
        Ok(())
    }

    #[tokio::test]
    async fn unix_listener_new_alias_cannot_take_over_a_missing_path() -> io::Result<()> {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir()?;
        let live = directory.path().join("live");
        let other = directory.path().join("other");
        let alias = directory.path().join("alias");
        fs::create_dir(&other)?;
        symlink(&other, &alias)?;
        let new = alias.join("live");
        let mut previous = Listeners::default();
        let policy = owner_only_policy();
        previous.bind(&live, policy)?;
        fs::remove_file(&live)?;
        let mut candidate = Listeners::prepare(&previous, [(new.as_path(), None)])?;
        fs::remove_file(&alias)?;
        symlink(directory.path(), &alias)?;
        assert!(candidate.bind(&new, None).is_err());
        assert!(!live.try_exists()?);
        Ok(())
    }

    #[tokio::test]
    async fn unix_listener_missing_path_keeps_its_policy_until_restart() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("live.sock");
        let policy = owner_only_policy();
        let mut previous = Listeners::default();
        let old = previous.bind(&path, policy)?;
        fs::remove_file(&path)?;
        assert!(Listeners::prepare(&previous, [(path.as_path(), None)]).is_err());
        assert!(previous.bind(&path, None).is_err());
        assert!(!path.try_exists()?);
        let mut next = Listeners::prepare(&previous, [(path.as_path(), policy)])?;
        let fresh = next.bind(&path, policy)?;
        assert!(!Arc::ptr_eq(&old, &fresh));
        assert_eq!(path.symlink_metadata()?.mode() & 0o777, 0o600);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unix_listener_distinguishes_bound_from_stale() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let socket_path = || {
            directory
                .path()
                .join(format!("{}.sock", rand::random::<u64>()))
        };
        let path = socket_path();
        let owner = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        owner.bind(&SockAddr::unix(&path)?)?;
        let node = Node::require(&path)?;
        let mut listeners = Listeners::default();
        assert!(listeners.bind(&path, None).is_err());
        node.require_match(&path)?;

        let renamed = socket_path();
        fs::rename(&path, &renamed)?;
        assert!(listeners.bind(&renamed, None).is_err());
        node.require_match(&renamed)?;

        drop(owner);
        fs::hard_link(&renamed, &path)?;
        assert!(listeners.bind(&renamed, None).is_err());
        fs::remove_file(&path)?;
        if diag::appears_stale(&renamed) == Some(true) {
            listeners.bind(&renamed, None)?;
        } else {
            assert!(listeners.bind(&renamed, None).is_err());
            node.require_match(&renamed)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unix_listener_restrictive_umask_keeps_staging_private_and_usable() -> io::Result<()> {
        const CHILD: &str = "SHOES_SOCKET_UMASK_TEST";
        if std::env::var_os(CHILD).is_none() {
            shoes_test_support::isolated::run_isolated(
                "tcp::tcp_server::unix::recovery_tests::unix_listener_restrictive_umask_keeps_staging_private_and_usable",
                CHILD,
                "1",
            );
            return Ok(());
        }
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("test.sock");
        unsafe { libc::umask(0o777) };
        let mut listeners = Listeners::default();
        listeners.bind(&path, owner_only_policy())?;
        assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o600);
        assert_eq!(fs::read_dir(directory.path())?.count(), 1);
        assert_eq!(unsafe { libc::umask(0o777) }, 0o777);
        Ok(())
    }
}
