//! Public keys as cloud KMSes return them: DER SubjectPublicKeyInfo, PEM
//! wrapped from Google Cloud KMS and raw from AWS KMS.

use bitcoin::secp256k1;

use crate::Error;

/// DER SubjectPublicKeyInfo headers: id-ecPublicKey with secp256k1 and an
/// uncompressed point, and id-Ed25519. The key follows as the rest of the
/// BIT STRING.
const SECP256K1_PREFIX: &[u8] = &[
    0x30, 0x56, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x0a, 0x03, 0x42, 0x00,
];
const ED25519_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Raw key bytes from a DER SubjectPublicKeyInfo of the expected algorithm.
/// A key of another type or curve is rejected.
fn key<'a>(der: &'a [u8], prefix: &[u8]) -> Result<&'a [u8], Error> {
    der.strip_prefix(prefix)
        .ok_or_else(|| Error::PublicKey("KMS key has the wrong algorithm".to_owned()))
}

pub(crate) fn secp256k1(der: &[u8]) -> Result<secp256k1::PublicKey, Error> {
    secp256k1::PublicKey::from_slice(key(der, SECP256K1_PREFIX)?)
        .map_err(|err| Error::PublicKey(err.to_string()))
}

pub(crate) fn ed25519(der: &[u8]) -> Result<ed25519_dalek::VerifyingKey, Error> {
    let key: [u8; 32] = key(der, ED25519_PREFIX)?
        .try_into()
        .map_err(|_| Error::PublicKey("bad Ed25519 key length".to_owned()))?;
    ed25519_dalek::VerifyingKey::from_bytes(&key).map_err(|err| Error::PublicKey(err.to_string()))
}

/// DER from a PEM `PUBLIC KEY` block.
#[cfg(feature = "gcp-kms")]
pub(crate) fn from_pem(pem: &str) -> Result<Vec<u8>, Error> {
    use bitcoin::base64::{Engine as _, engine::general_purpose::STANDARD};
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    STANDARD
        .decode(body)
        .map_err(|err| Error::PublicKey(err.to_string()))
}

/// For tests: `key` wrapped as a DER SubjectPublicKeyInfo.
#[cfg(all(test, feature = "aws-kms"))]
pub(crate) fn secp256k1_der(key: &secp256k1::PublicKey) -> Vec<u8> {
    [SECP256K1_PREFIX, &key.serialize_uncompressed()].concat()
}

#[cfg(all(test, feature = "aws-kms"))]
pub(crate) fn ed25519_der(key: &ed25519_dalek::VerifyingKey) -> Vec<u8> {
    [ED25519_PREFIX, key.as_bytes()].concat()
}
