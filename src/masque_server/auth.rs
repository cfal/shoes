use std::io;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use subtle::ConstantTimeEq;

use crate::config::MasqueUserConfig;

pub(super) struct Credential {
    scheme: &'static str,
    token: String,
    identity: String,
}

impl Credential {
    pub fn new(user: &MasqueUserConfig) -> io::Result<Self> {
        let (scheme, token, fallback) = match (&user.username, &user.password, &user.bearer_token) {
            (Some(name), Some(password), None)
                if !name.is_empty() && !name.contains(':') && !password.is_empty() =>
            {
                (
                    "Basic",
                    STANDARD.encode(format!("{name}:{password}")),
                    name.as_str(),
                )
            }
            (None, None, Some(token))
                if !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()) =>
            {
                ("Bearer", token.clone(), "bearer")
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MASQUE user requires either username and password or bearer_token",
                ));
            }
        };
        Ok(Self {
            scheme,
            token,
            identity: if user.name.is_empty() {
                fallback.to_owned()
            } else {
                user.name.clone()
            },
        })
    }
}

pub(super) fn challenges(users: &[Credential]) -> &'static [&'static str] {
    const BASIC: &str = r#"Basic realm="masque""#;
    const BEARER: &str = r#"Bearer realm="masque""#;
    let basic = users.iter().any(|user| user.scheme == "Basic");
    let bearer = users.iter().any(|user| user.scheme == "Bearer");
    match (basic, bearer) {
        (true, true) => &[BASIC, BEARER],
        (true, false) => &[BASIC],
        (false, true) => &[BEARER],
        (false, false) => &[],
    }
}

pub(super) fn authenticate<'a>(users: &'a [Credential], header: Option<&str>) -> Option<&'a str> {
    if users.is_empty() {
        return Some("anonymous");
    }
    let (scheme, token) = header?.split_once(' ')?;
    let token = token.trim_start_matches(' ').as_bytes();
    let mut identity = None;
    for user in users {
        if user.scheme.eq_ignore_ascii_case(scheme)
            && bool::from(user.token.as_bytes().ct_eq(token))
        {
            identity = Some(user.identity.as_str());
        }
    }
    identity
}
