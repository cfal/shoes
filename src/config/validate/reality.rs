use super::*;

/// Validates Reality private_key to ensure it's a valid base64url-encoded X25519 key.
pub(super) fn validate_reality_private_key(
    private_key: &str,
    target_name: &str,
) -> std::io::Result<[u8; 32]> {
    decode_private_key(private_key).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "REALITY target '{}': invalid private_key: {}",
                target_name, e
            ),
        )
    })
}

/// Validates Reality client short_id to ensure it's a valid hexadecimal string
pub(in crate::config) fn validate_reality_client_short_id(
    short_id: &str,
) -> std::io::Result<[u8; 8]> {
    if short_id.len() > 16 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Reality client short_id is too long: '{}' ({} chars, max 16)",
                short_id,
                short_id.len()
            ),
        ));
    }

    if !short_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Reality client short_id contains non-hexadecimal characters: '{}'. \
                 Only 0-9, a-f, and A-F are allowed.",
                short_id
            ),
        ));
    }

    decode_short_id(short_id).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Reality client short_id decode failed: {}", e),
        )
    })
}

pub(super) fn validate_reality_server_short_ids(
    short_ids: OneOrSome<String>,
    target_name: &str,
) -> std::io::Result<OneOrSome<Compiled<[u8; 8]>>> {
    let is_default = match &short_ids {
        OneOrSome::One(id) => id == DEFAULT_REALITY_SHORT_ID,
        OneOrSome::Some(ids) => ids.len() == 1 && ids[0] == DEFAULT_REALITY_SHORT_ID,
    };

    if is_default {
        log::warn!(
            "Reality server '{}' using default short_ids (all zeros). \
             For better security in production, configure explicit short_ids.",
            target_name
        );
    }

    for (i, short_id) in short_ids.iter().enumerate() {
        if short_id.len() > 16 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "REALITY target '{}': short_ids[{}] is too long: '{}' ({} chars, max 16)",
                    target_name,
                    i,
                    short_id,
                    short_id.len()
                ),
            ));
        }

        if !short_id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "REALITY target '{}': short_ids[{}] contains non-hexadecimal characters: '{}'. \
                     Only 0-9, a-f, and A-F are allowed.",
                    target_name, i, short_id
                ),
            ));
        }
    }

    let convert = |text: String| decode_short_id(&text).map(|bytes| Compiled::new(text, bytes));
    Ok(match short_ids {
        OneOrSome::One(id) => OneOrSome::One(convert(id)?),
        OneOrSome::Some(ids) => OneOrSome::Some(
            ids.into_iter()
                .map(convert)
                .collect::<std::io::Result<_>>()?,
        ),
    })
}

/// Validates that Vision is only enabled when the inner protocol is VLESS (client-side)
pub(crate) fn validate_client_vision_protocol(
    vision_enabled: bool,
    protocol: &ClientProxyConfig,
    config_type: &str,
) -> std::io::Result<()> {
    if !vision_enabled {
        return Ok(());
    }

    match protocol {
        ClientProxyConfig::Vless { encryption, .. } if !encryption.is_disabled() => {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Native VLESS encryption requires outer TLS/REALITY vision: false; set vision: true on VLESS instead",
            ))
        }
        ClientProxyConfig::Vless { .. } => Ok(()),
        other_protocol => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{} client config has vision=true but inner protocol is {} (not VLESS). \
                 Vision (XTLS-RPRX-Vision) requires VLESS as the inner protocol. \
                 Either set vision=false or change the inner protocol to VLESS.",
                config_type,
                other_protocol.protocol_name()
            ),
        )),
    }
}

pub(crate) fn validate_resolved_client_vision_protocol(
    vision_enabled: bool,
    protocol: &ResolvedClientProxyConfig,
    config_type: &str,
) -> std::io::Result<()> {
    if !vision_enabled {
        return Ok(());
    }

    match protocol {
        ResolvedClientProxyConfig::Vless { encryption, .. } if !encryption.is_disabled() => {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Native VLESS encryption requires outer TLS/REALITY vision: false; set vision: true on VLESS instead",
            ))
        }
        ResolvedClientProxyConfig::Vless { .. } => Ok(()),
        other_protocol => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{} client config has vision=true but inner protocol is {} (not VLESS). \
                 Vision (XTLS-RPRX-Vision) requires VLESS as the inner protocol. \
                 Either set vision=false or change the inner protocol to VLESS.",
                config_type,
                other_protocol.protocol_name()
            ),
        )),
    }
}

pub(crate) fn validate_server_vision(
    vision: bool,
    protocol: &ServerProxyConfig,
) -> std::io::Result<()> {
    if vision
        && matches!(protocol, ServerProxyConfig::Vless { decryption, .. } if !decryption.is_disabled())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Native VLESS decryption requires outer TLS/REALITY vision: false; set vision: true on VLESS instead",
        ));
    }
    if vision && !matches!(protocol, ServerProxyConfig::Vless { .. }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Server Vision requires VLESS as the inner protocol",
        ));
    }
    Ok(())
}

pub(crate) fn validate_resolved_server_vision(
    vision: bool,
    protocol: &ResolvedServerProxyConfig,
) -> std::io::Result<()> {
    if vision
        && matches!(protocol, ResolvedServerProxyConfig::Vless { decryption, .. } if !decryption.is_disabled())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Native VLESS decryption requires outer TLS/REALITY vision: false; set vision: true on VLESS instead",
        ));
    }
    if vision && !matches!(protocol, ResolvedServerProxyConfig::Vless { .. }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Server Vision requires VLESS as the inner protocol",
        ));
    }
    Ok(())
}
