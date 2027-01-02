use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct LabelKey([u8; 32]);

impl LabelKey {
    #[cfg(test)]
    pub(crate) fn example(byte: u8) -> Self {
        Self([byte; 32])
    }

    pub(crate) fn generate() -> io::Result<Self> {
        let mut bytes = [0; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| io::Error::other("Could not create a local assessment label key."))?;
        Ok(Self(bytes))
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

fn alias(key: &[u8], domain: &[u8], value: &[u8], prefix: &str, bytes: usize) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut mac = hmac::Context::with_key(&key);
    mac.update(domain);
    mac.update(value);
    let tag = mac.sign();
    format!("{prefix}{}", hex::encode(&tag.as_ref()[..bytes]))
}

pub(super) fn host(key: Option<&[u8]>) -> String {
    key.map_or_else(
        || "server".to_owned(),
        |key| alias(key, b"paperplanes.host-label.v2\0", b"", "host-", 12),
    )
}

pub(super) fn image(key: &[u8], name: &str) -> String {
    alias(
        key,
        b"paperplanes.image-label.v2\0",
        name.as_bytes(),
        "image-",
        12,
    )
}

pub(super) fn disk(key: Option<&[u8]>, path: &str) -> String {
    // A standalone report can still label disks without a machine ID. Every
    // connected collection supplies its own private label key.
    alias(
        key.unwrap_or_default(),
        b"paperplanes.disk-label.v2\0",
        path.as_bytes(),
        "disk-",
        8,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_are_stable_after_storage_and_change_for_each_connection() {
        let first = LabelKey::generate().unwrap();
        let stored = serde_json::to_vec(&first).unwrap();
        let reloaded: LabelKey = serde_json::from_slice(&stored).unwrap();
        let reconnect = LabelKey::generate().unwrap();
        assert_eq!(first.bytes().len(), 32);
        assert_ne!(first.bytes(), reconnect.bytes());
        let report_aliases = |key: &LabelKey| {
            let key = key.bytes();
            [
                host(Some(key)),
                image(key, ""),
                image(key, "registry.invalid/example:private"),
                disk(Some(key), ""),
                disk(Some(key), "/sys/devices/example/disk/sda"),
                disk(Some(key), "/sys/devices/example/disk/sda/sda1"),
            ]
        };
        let original = report_aliases(&first);
        assert_eq!(original, report_aliases(&reloaded));
        assert!(
            original
                .iter()
                .zip(report_aliases(&reconnect))
                .all(|(a, b)| a != &b)
        );
        // Empty host/image/disk inputs prove that the domains themselves differ.
        assert_ne!(
            original[0].strip_prefix("host-"),
            original[1].strip_prefix("image-")
        );
        assert_ne!(&original[0][5..21], &original[3][5..]);
        assert_ne!(&original[1][6..22], &original[3][5..]);
    }
}
