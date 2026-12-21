//! A 32-byte key that never shows in a log.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};

/// A WireGuard key, public or not. `Debug` hides it, so that a private or
/// pre-shared key cannot reach a log through a derived `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Key(pub [u8; 32]);

impl Key {
    /// The base64 form `wg` reads and writes.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }

    pub fn from_base64(text: &str) -> Option<Self> {
        let bytes = STANDARD.decode(text.trim()).ok()?;
        bytes.try_into().ok().map(Key)
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

impl Serialize for Key {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_base64())
    }
}

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Key::from_base64(&text).ok_or_else(|| D::Error::custom("not a 32-byte base64 key"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_and_debug_hides_the_bytes() {
        let key = Key([7; 32]);
        assert_eq!(Key::from_base64(&key.to_base64()), Some(key.clone()));
        assert_eq!(Key::from_base64("c2hvcnQ="), None);
        assert_eq!(format!("{key:?}"), "Key(..)");
    }
}
