use serde::{Deserialize, Serialize};
use std::{fmt, io, sync::Arc};
use tendns::{Policy, names::canonical_name, protocol::Secret};
use zeroize::Zeroizing;

#[derive(Clone, PartialEq, Eq)]
struct Key(Zeroizing<String>);

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}
impl Serialize for Key {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}
impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let key = Zeroizing::new(String::deserialize(d)?);
        Secret::decode(&key).map_err(serde::de::Error::custom)?;
        Ok(Self(key))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Discovery {
    domain: String,
    key: Key,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TendnsSettings {
    discovery: Vec<Discovery>,
    hex_zones: Vec<String>,
}

impl<'de> Deserialize<'de> for TendnsSettings {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            #[serde(default)]
            discovery: Vec<Discovery>,
            #[serde(default)]
            hex_zones: Vec<String>,
        }
        // YAML type errors can repeat secret values supplied at the wrong level.
        let value = serde_yaml::Value::deserialize(d)?;
        let fields: Fields = serde_yaml::from_value(value)
            .map_err(|_| serde::de::Error::custom("invalid tendns settings or key"))?;
        Ok(Self {
            discovery: fields.discovery,
            hex_zones: fields.hex_zones,
        })
    }
}

#[derive(Clone)]
pub(crate) struct PrivateDns {
    settings: TendnsSettings,
    pub policy: Arc<Policy>,
}

impl PartialEq for PrivateDns {
    fn eq(&self, other: &Self) -> bool {
        self.settings == other.settings
    }
}

impl TendnsSettings {
    pub(crate) fn compile(&self) -> io::Result<PrivateDns> {
        self.policy()
            .map(|policy| PrivateDns {
                settings: self.clone(),
                policy: Arc::new(policy),
            })
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("global_settings.tendns: {e}"),
                )
            })
    }
    fn policy(&self) -> anyhow::Result<Policy> {
        anyhow::ensure!(
            !self.discovery.is_empty() || !self.hex_zones.is_empty(),
            "expected discovery or hex_zones"
        );
        let discovery = self
            .discovery
            .iter()
            .map(|d| {
                Ok(tendns::Discovery {
                    domain: canonical_name(&d.domain)?,
                    key: Arc::new(Secret::decode(&d.key.0)?),
                })
            })
            .collect::<anyhow::Result<_>>()?;
        let zones = self
            .hex_zones
            .iter()
            .map(|z| canonical_name(z))
            .collect::<anyhow::Result<_>>()?;
        Policy::new(discovery, zones, 60, 1024)
    }
}

#[derive(Clone, Default)]
pub struct DnsGroups {
    pub(crate) groups: Vec<super::ExpandedDnsGroup>,
    pub(crate) private: Option<Arc<PrivateDns>>,
}
impl std::ops::Deref for DnsGroups {
    type Target = Vec<super::ExpandedDnsGroup>;
    fn deref(&self) -> &Self::Target {
        &self.groups
    }
}
impl std::ops::DerefMut for DnsGroups {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.groups
    }
}
impl<'a> IntoIterator for &'a DnsGroups {
    type Item = &'a super::ExpandedDnsGroup;
    type IntoIter = std::slice::Iter<'a, super::ExpandedDnsGroup>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
impl<'a> IntoIterator for &'a mut DnsGroups {
    type Item = &'a mut super::ExpandedDnsGroup;
    type IntoIter = std::slice::IterMut<'a, super::ExpandedDnsGroup>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}
impl IntoIterator for DnsGroups {
    type Item = super::ExpandedDnsGroup;
    type IntoIter = std::vec::IntoIter<Self::Item>;
    fn into_iter(self) -> Self::IntoIter {
        self.groups.into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::super::GlobalSettings;
    #[test]
    fn rejected_values_and_debug_hide_secrets() {
        let secret = tendns::protocol::Secret::generate().unwrap();
        for value in [
            secret.clone(),
            format!("{{hex_zones: {secret}}}"),
            format!("{{discovery: {secret}}}"),
            format!("{{discovery: [{secret}]}}"),
            format!("{{discovery: [{{domain: home.test, key: [{secret}]}}]}}"),
            format!("{{{secret}: null}}"),
        ] {
            for error in [
                serde_yaml::from_str::<super::TendnsSettings>(&value).unwrap_err(),
                serde_yaml::from_str::<GlobalSettings>(&format!("tendns: {value}")).unwrap_err(),
            ] {
                assert!(!format!("{error:?} {error}").contains(&secret));
            }
        }
        let error =
            serde_yaml::from_str::<crate::config::Config>(&format!("global_settings: {secret}"))
                .unwrap_err();
        assert!(!format!("{error:?} {error}").contains(&secret));
        let settings = serde_yaml::from_str::<GlobalSettings>(&format!(
            "tendns: {{discovery: [{{domain: home.test, key: {secret}}}]}}"
        ))
        .unwrap();
        assert!(!format!("{settings:?}").contains(&secret));
        assert!(settings.tendns.unwrap().compile().is_ok());
    }

    #[test]
    fn validates_namespaces() {
        let key = tendns::protocol::Secret::generate().unwrap();
        let domain = format!("{{domain: home.test, key: {key}}}");
        for (block, valid) in [
            ("{}".into(), false),
            ("null".into(), true),
            (
                "{discovery: [{domain: home.test, key: invalid}]}".into(),
                false,
            ),
            (format!("{{discovery: [{domain}, {domain}]}}"), false),
            ("{hex_zones: [home.test, sub.home.test]}".into(), false),
            (
                format!("{{discovery: [{domain}], hex_zones: [sub.home.test]}}"),
                false,
            ),
            ("{hex_zones: [home.test], extra: true}".into(), false),
            (format!("{{discovery: [{domain}]}}"), true),
        ] {
            let yaml = format!(
                "- global_settings:\n    tendns: {block}\n- address: '127.0.0.1:1080'\n  protocol: {{type: socks}}"
            );
            let result = serde_yaml::from_str(&yaml)
                .map_err(std::io::Error::other)
                .and_then(crate::config::create_server_configs);
            assert_eq!(result.is_ok(), valid);
        }
    }
}
