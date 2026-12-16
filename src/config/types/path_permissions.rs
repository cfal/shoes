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
        let digits = value
            .as_str()
            .filter(|s| {
                (s.len() == 3 || (s.len() == 4 && s.starts_with('0')))
                    && s.bytes().all(|b| matches!(b, b'0'..=b'7'))
            })
            .ok_or_else(|| {
                D::Error::custom("mode must be a quoted octal string such as \"0660\"")
            })?;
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
            Self::Name(name) => {
                #[cfg(unix)]
                {
                    let name =
                        std::ffi::CString::new(name).map_err(|_| invalid(field, "invalid name"))?;
                    if field == "user" {
                        lookup(&name, libc::getpwnam_r, |entry| entry.pw_uid)
                    } else {
                        lookup(&name, libc::getgrnam_r, |entry| entry.gr_gid)
                    }
                    .map_err(|error| invalid(field, format!("cannot resolve {name:?}: {error}")))?
                }
                #[cfg(not(unix))]
                return Err(invalid(
                    field,
                    format!("Unix account {name:?} is unsupported"),
                ));
            }
        };
        // The all-ones value means "leave unchanged" to chown.
        if id == u32::MAX {
            return Err(invalid(field, "reserved ID"));
        }
        Ok(id)
    }
}

#[cfg(unix)]
fn lookup<T>(
    name: &std::ffi::CStr,
    find: unsafe extern "C" fn(
        *const libc::c_char,
        *mut T,
        *mut libc::c_char,
        usize,
        *mut *mut T,
    ) -> libc::c_int,
    id: impl Fn(&T) -> u32,
) -> io::Result<u32> {
    let mut buffer = vec![0u8; 1024];
    loop {
        let mut entry = std::mem::MaybeUninit::uninit();
        let mut result = std::ptr::null_mut();
        // Both reentrant lookup functions initialize entry on success. Only the
        // numeric ID is copied out before the backing buffer is dropped.
        let status = unsafe {
            find(
                name.as_ptr(),
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1024 * 1024 {
            buffer.resize(buffer.len() * 2, 0);
        } else if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        } else if result.is_null() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "unknown name"));
        } else {
            return Ok(id(unsafe { entry.assume_init_ref() }));
        }
    }
}
