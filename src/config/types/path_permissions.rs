use serde::{Deserialize, Serialize};
use std::io;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "I: Deserialize<'de>"))]
pub struct PathPermissions<I> {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub user: Option<I>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub group: Option<I>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mode: Option<Mode>,
}

// Explicit null must not silently remove an access restriction.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode(pub u32);

impl Serialize for Mode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{:04o}", self.0))
    }
}

impl<'de> Deserialize<'de> for Mode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        // A YAML number has already lost its radix (0o660 and 432 are indistinguishable).
        let value = serde_yaml::Value::deserialize(d)?;
        let invalid = || D::Error::custom("mode must be a quoted octal string such as \"0660\"");
        let digits = value.as_str().ok_or_else(invalid)?;
        let valid_length = digits.len() == 3 || (digits.len() == 4 && digits.starts_with('0'));
        if !valid_length || !digits.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return Err(invalid());
        }
        u32::from_str_radix(digits, 8)
            .map(Self)
            .map_err(D::Error::custom)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Principal {
    Id(u32),
    Name(String),
}

impl PathPermissions<Principal> {
    pub(crate) fn resolve(self) -> io::Result<PathPermissions<u32>> {
        if self.mode.is_some_and(|mode| mode.0 > 0o777) {
            return Err(invalid(
                "mode",
                "only permission bits 0000 through 0777 are supported",
            ));
        }
        Ok(PathPermissions {
            user: self.user.map(|p| p.resolve("user")).transpose()?,
            group: self.group.map(|p| p.resolve("group")).transpose()?,
            mode: self.mode,
        })
    }
}

fn invalid(field: &str, message: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("path_permissions.{field}: {message}"),
    )
}

impl Principal {
    fn resolve(self, field: &str) -> io::Result<u32> {
        let id = match self {
            Self::Id(id) => id,
            Self::Name(name) if name.bytes().all(|b| b.is_ascii_digit()) => name
                .parse()
                .map_err(|_| invalid(field, "invalid numeric ID"))?,
            Self::Name(name) => resolve_name(field, name)?,
        };
        // The all-ones value means "leave unchanged" to chown.
        if id == u32::MAX {
            return Err(invalid(field, "reserved ID"));
        }
        Ok(id)
    }
}

#[cfg(not(unix))]
fn resolve_name(field: &str, name: String) -> io::Result<u32> {
    Err(invalid(
        field,
        format!("Unix account {name:?} is unsupported"),
    ))
}

#[cfg(unix)]
fn resolve_name(field: &str, name: String) -> io::Result<u32> {
    let name = std::ffi::CString::new(name).map_err(|_| invalid(field, "invalid name"))?;
    let result = unsafe {
        if field == "user" {
            lookup(name.as_ptr(), libc::getpwnam_r, |entry| entry.pw_uid)
        } else {
            lookup(name.as_ptr(), libc::getgrnam_r, |entry| entry.gr_gid)
        }
    };
    result
        .and_then(|id| id.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown name")))
        .map_err(|error| invalid(field, format!("cannot resolve {name:?}: {error}")))
}

// SAFETY: The key must remain valid for the reentrant libc lookup. On success
// with a non-null result, the function must have initialized the entry.
#[cfg(unix)]
unsafe fn lookup<K: Copy, T, R>(
    key: K,
    find: unsafe extern "C" fn(K, *mut T, *mut libc::c_char, usize, *mut *mut T) -> libc::c_int,
    read: impl FnOnce(&T) -> R,
) -> io::Result<Option<R>> {
    let mut buffer = vec![0u8; 1024];
    loop {
        let mut entry = std::mem::MaybeUninit::uninit();
        let mut result = std::ptr::null_mut();
        let status = unsafe {
            find(
                key,
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1024 * 1024 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        if result.is_null() {
            return Ok(None);
        }
        return Ok(Some(read(unsafe { entry.assume_init_ref() })));
    }
}

#[cfg(all(unix, test))]
#[test]
fn path_permissions_resolve_groups_by_id_and_name() {
    let resolve_group = |group| {
        PathPermissions {
            user: None,
            group: Some(group),
            mode: None,
        }
        .resolve()
        .unwrap()
        .group
    };
    let egid = unsafe { libc::getegid() };
    assert_eq!(resolve_group(Principal::Id(egid)), Some(egid));

    // Containers may run with a numeric GID absent from the group database.
    for gid in [egid, 0] {
        let name = unsafe {
            lookup(gid, libc::getgrgid_r, |entry| {
                std::ffi::CStr::from_ptr(entry.gr_name)
                    .to_str()
                    .unwrap()
                    .to_owned()
            })
        }
        .unwrap();
        if let Some(name) = name {
            assert_eq!(resolve_group(Principal::Name(name)), Some(gid));
            break;
        }
    }
}
