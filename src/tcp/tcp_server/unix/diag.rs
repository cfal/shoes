//! Checks for a local owner between bind and listen, when connect can return ECONNREFUSED.
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::time::{Duration, Instant};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const UNIX_DIAG_NAME: u16 = 0;
const UNIX_DIAG_VFS: u16 = 1;
const SEQUENCE: u32 = 1;

// Linux UAPI nlmsghdr followed by unix_diag_req, in native byte order.
fn dump_request() -> [u8; 40] {
    let mut request = [0u8; 40];
    let length = request.len() as u32;
    request[..4].copy_from_slice(&length.to_ne_bytes());
    request[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    request[6..8].copy_from_slice(&flags.to_ne_bytes());
    request[8..12].copy_from_slice(&SEQUENCE.to_ne_bytes());
    request[16] = libc::AF_UNIX as u8;
    request[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());
    let show = (1u32 << UNIX_DIAG_VFS) | (1u32 << UNIX_DIAG_NAME);
    request[28..32].copy_from_slice(&show.to_ne_bytes());
    request
}

// Only a complete kernel dump without a match permits cleanup. Missing
// unix_diag support, restricted netlink access and malformed replies fail closed.
pub(super) fn appears_stale(path: &Path) -> Option<bool> {
    let metadata = path.symlink_metadata().ok()?;
    if !metadata.file_type().is_socket() || metadata.nlink() != 1 {
        return Some(false);
    }
    let name = path.file_name()?.as_encoded_bytes();
    let socket = socket2::Socket::new(
        libc::AF_NETLINK.into(),
        socket2::Type::DGRAM,
        Some(libc::NETLINK_SOCK_DIAG.into()),
    )
    .ok()?;
    let timeout = Duration::from_millis(250);
    socket.set_read_timeout(Some(timeout)).ok()?;
    let request = dump_request();
    if socket.send(&request).ok()? != request.len() {
        return None;
    }

    let mut buffer = vec![0u8; 64 * 1024];
    let mut remaining = 4 * 1024 * 1024usize;
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut sender: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // MSG_TRUNC returns the full datagram length even when the buffer was short.
        let received = unsafe {
            libc::recvfrom(
                socket.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_TRUNC,
                (&raw mut sender).cast(),
                &mut len,
            )
        };
        if received <= 0
            || len as usize != size_of::<libc::sockaddr_nl>()
            || sender.nl_family as i32 != libc::AF_NETLINK
            || sender.nl_pid != 0
        {
            return None;
        }
        remaining = remaining.checked_sub(received as usize)?;
        let bytes = buffer.get(..received as usize)?;
        match parse_datagram(bytes, metadata.ino() as u32, name)? {
            Dump::More => continue,
            Dump::Occupied => return Some(false),
            Dump::Complete => return Some(true),
        }
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
enum Dump {
    More,
    Occupied,
    Complete,
}

fn parse_datagram(mut bytes: &[u8], inode: u32, name: &[u8]) -> Option<Dump> {
    loop {
        let length = u32::from_ne_bytes(*bytes.first_chunk()?) as usize;
        let message = bytes.get(..length)?;
        let header = message.first_chunk::<16>()?;
        let kind = u16::from_ne_bytes([header[4], header[5]]);
        let flags = u16::from_ne_bytes([header[6], header[7]]);
        if flags & libc::NLM_F_DUMP_INTR as u16 != 0 || header[8..12] != SEQUENCE.to_ne_bytes() {
            return None;
        }
        bytes = bytes.get(length.checked_next_multiple_of(4)?..)?;
        let payload = &message[16..];
        match i32::from(kind) {
            libc::NLMSG_DONE => {
                return (bytes.is_empty() && payload.starts_with(&0i32.to_ne_bytes()))
                    .then_some(Dump::Complete);
            }
            libc::NLMSG_ERROR if payload.starts_with(&0i32.to_ne_bytes()) => {}
            k if k == i32::from(SOCK_DIAG_BY_FAMILY) => {
                if matches_socket(payload, inode, name)? {
                    return Some(Dump::Occupied);
                }
            }
            _ => return None,
        }
        if bytes.is_empty() {
            return Some(Dump::More);
        }
    }
}

fn matches_socket(payload: &[u8], inode: u32, name: &[u8]) -> Option<bool> {
    // unix_diag_msg is followed by aligned netlink attributes. The VFS
    // device can differ from stat on overlayfs and btrfs. A matching low
    // inode or basename is sufficient reason to leave the node alone.
    if *payload.first()? != libc::AF_UNIX as u8 {
        return None;
    }
    let mut attrs = payload.get(16..)?;
    while !attrs.is_empty() {
        let [a, b, c, d] = *attrs.first_chunk()?;
        let length = usize::from(u16::from_ne_bytes([a, b]));
        let value = attrs.get(4..length)?;
        match u16::from_ne_bytes([c, d]) {
            UNIX_DIAG_VFS => {
                if value.len() != 8 {
                    return None;
                }
                if u32::from_ne_bytes(*value.first_chunk()?) == inode {
                    return Some(true);
                }
            }
            UNIX_DIAG_NAME if !value.starts_with(&[0]) => {
                let path = value.strip_suffix(&[0]).unwrap_or(value);
                if path.rsplit(|&b| b == b'/').next() == Some(name) {
                    return Some(true);
                }
            }
            _ => {}
        }
        attrs = attrs.get(length.next_multiple_of(4)..)?;
    }
    Some(false)
}

#[cfg(test)]
fn socket_message(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut message = vec![0; 16];
    message[0] = libc::AF_UNIX as u8;
    message.extend_from_slice(&(4 + value.len() as u16).to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(value);
    message
}

#[test]
fn unix_listener_diag_distinguishes_filesystem_and_abstract_names() {
    let mut message = socket_message(UNIX_DIAG_NAME, b"./x/a\nb\0");
    assert_eq!(matches_socket(&message, 1, b"a\nb"), Some(true));
    message[20] = 0;
    assert_eq!(matches_socket(&message, 1, b"a\nb"), Some(false));
    message.pop();
    assert_eq!(matches_socket(&message, 1, b"a\nb"), None);
}

#[cfg(test)]
fn frame(kind: i32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 16];
    bytes[..4].copy_from_slice(&(16 + payload.len() as u32).to_ne_bytes());
    bytes[4..6].copy_from_slice(&(kind as u16).to_ne_bytes());
    bytes[6..8].copy_from_slice(&(libc::NLM_F_MULTI as u16).to_ne_bytes());
    bytes[8..12].copy_from_slice(&SEQUENCE.to_ne_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn unix_listener_diag_requires_a_successful_complete_dump() {
    let parse = |bytes: &[u8]| parse_datagram(bytes, 42, b"test.sock");
    let done = frame(libc::NLMSG_DONE, &0i32.to_ne_bytes());
    let ack = frame(libc::NLMSG_ERROR, &0i32.to_ne_bytes());
    assert_eq!(parse(&done), Some(Dump::Complete));
    assert_eq!(parse(&ack), Some(Dump::More));
    for kind in [libc::NLMSG_DONE, libc::NLMSG_ERROR] {
        assert_eq!(parse(&frame(kind, &(-libc::EPERM).to_ne_bytes())), None);
        assert_eq!(parse(&frame(kind, &[])), None);
    }
    let mut interrupted = done.clone();
    interrupted[6..8].copy_from_slice(&(libc::NLM_F_DUMP_INTR as u16).to_ne_bytes());
    assert_eq!(parse(&interrupted), None);
    let mut wrong_sequence = done.clone();
    wrong_sequence[8..12].copy_from_slice(&(SEQUENCE + 1).to_ne_bytes());
    assert_eq!(parse(&wrong_sequence), None);
    for len in 0..done.len() {
        assert_eq!(parse(&done[..len]), None);
    }
    assert_eq!(parse(&[ack, done[..19].to_vec()].concat()), None);
}

#[test]
fn unix_listener_diag_checks_every_message_before_cleanup() {
    let vfs = [42u32.to_ne_bytes(), 0u32.to_ne_bytes()].concat();
    let payload = socket_message(UNIX_DIAG_VFS, &vfs);
    let mut bytes = frame(libc::NLMSG_ERROR, &0i32.to_ne_bytes());
    bytes.extend(frame(i32::from(SOCK_DIAG_BY_FAMILY), &payload));
    assert_eq!(parse_datagram(&bytes, 7, b"other"), Some(Dump::More));
    bytes.extend(frame(libc::NLMSG_DONE, &0i32.to_ne_bytes()));
    assert_eq!(parse_datagram(&bytes, 7, b"other"), Some(Dump::Complete));
    assert_eq!(parse_datagram(&bytes, 42, b"renamed"), Some(Dump::Occupied));
}
