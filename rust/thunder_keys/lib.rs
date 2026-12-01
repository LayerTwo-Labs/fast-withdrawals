//! Thunder's BIP32-style key derivation over ristretto255, as implemented by
//! thunder-rust (`lib/wallet/bip32.rs` with the `bip32ish` crate).
//!
//! Receive keys live at `m/43'/1899'/0'/9'/0'/i`. The last step is
//! non-hardened, so the account [`Xpub`] derives every receive address without
//! any private key.
//!
//! An [`Xpub`] can also carry a [`Scheme::Legacy`] account key, for the
//! receive indexes below a cutover.

use std::{fmt, str::FromStr};

use curve25519_dalek::{
    RistrettoPoint, Scalar, ristretto::CompressedRistretto, traits::Identity as _,
};
use hmac::{Hmac, KeyInit as _, Mac};
use sha2::{Digest as _, Sha256, Sha512};
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};

/// Thunder's sidechain slot.
const SIDECHAIN: u32 = 9;
const HARDENED: u32 = 1 << 31;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid mnemonic: {0}")]
    Mnemonic(#[from] bip39::Error),
    #[error("invalid xpub: {0}")]
    Xpub(&'static str),
    #[error("index {0} is hardened")]
    HardenedIndex(u32),
}

/// The hash behind each derivation step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scheme {
    /// HMAC-SHA512, as in BIP32, with the top 3 bits of the 256-bit left
    /// half cleared before reducing.
    Legacy,
    /// Keyed BLAKE3 in XOF mode, reducing 512 bits. Thunder's wallet uses
    /// this one.
    Current,
}

/// A 20-byte Thunder address, displayed as base58 without checksum.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Address(pub [u8; 20]);

impl Address {
    fn from_pubkey(pubkey: &RistrettoPoint) -> Self {
        let mut hasher = blake3::Hasher::new();
        let mut reader = hasher.update(pubkey.compress().as_bytes()).finalize_xof();
        let mut out = [0u8; 20];
        reader.fill(&mut out);
        Self(out)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&bs58::encode(self.0).into_string())
    }
}

impl FromStr for Address {
    type Err = bs58::decode::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut out = [0u8; 20];
        let n = bs58::decode(s).onto(&mut out)?;
        if n != 20 {
            return Err(bs58::decode::Error::BufferTooSmall);
        }
        Ok(Self(out))
    }
}

/// One derivation step's output: the scalar tweak (or master secret) and the
/// next chain code. The hash input is the same under both schemes.
fn derive_step(scheme: Scheme, chaincode: &[u8; 32], parts: &[&[u8]]) -> (Scalar, [u8; 32]) {
    match scheme {
        Scheme::Legacy => hmac_scalar_and_chaincode(chaincode, parts),
        Scheme::Current => {
            let mut hasher = blake3::Hasher::new_keyed(chaincode);
            for part in parts {
                hasher.update(part);
            }
            xof_scalar_and_chaincode(hasher)
        }
    }
}

/// HMAC-SHA512 of `parts`: the left half with its top 3 bits cleared, as a
/// big-endian integer reduced mod ℓ, and the right half as the chain code.
fn hmac_scalar_and_chaincode(key: &[u8], parts: &[&[u8]]) -> (Scalar, [u8; 32]) {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        mac.update(part);
    }
    let digest = Zeroizing::new(<[u8; 64]>::from(mac.finalize().into_bytes()));
    let (left, right) = digest.split_at(32);
    let mut left = Zeroizing::new(<[u8; 32]>::try_from(left).expect("32 bytes"));
    left[0] &= 0b0001_1111;
    left.reverse();
    (
        Scalar::from_bytes_mod_order(*left),
        right.try_into().expect("32 bytes"),
    )
}

/// Reads 64 bytes, reduced as a big-endian integer, then a 32-byte chain code.
fn xof_scalar_and_chaincode(hasher: blake3::Hasher) -> (Scalar, [u8; 32]) {
    let mut reader = hasher.finalize_xof();
    let mut wide = Zeroizing::new([0u8; 64]);
    reader.fill(wide.as_mut());
    wide.reverse();
    let mut chaincode = [0u8; 32];
    reader.fill(&mut chaincode);
    (Scalar::from_bytes_mod_order_wide(&wide), chaincode)
}

/// An extended private key. Only for offline tools and tests. Wiped from
/// memory when dropped.
#[derive(Clone)]
pub struct Xpriv {
    scheme: Scheme,
    secret: Scalar,
    chaincode: [u8; 32],
}

impl Drop for Xpriv {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.chaincode.zeroize();
    }
}

impl Xpriv {
    pub fn from_seed(scheme: Scheme, seed: &[u8]) -> Self {
        let (secret, chaincode) = match scheme {
            // Keyed like BIP32's master key.
            Scheme::Legacy => hmac_scalar_and_chaincode(b"Bitcoin seed", &[seed]),
            Scheme::Current => {
                let mut hasher = blake3::Hasher::new_derive_key("Thunder seed");
                hasher.update(seed);
                xof_scalar_and_chaincode(hasher)
            }
        };
        Self {
            scheme,
            secret,
            chaincode,
        }
    }

    /// The master key for a BIP39 mnemonic with an empty passphrase.
    pub fn from_mnemonic(scheme: Scheme, phrase: &str) -> Result<Self, Error> {
        let mnemonic = bip39::Mnemonic::parse(phrase)?;
        Ok(Self::from_seed(
            scheme,
            Zeroizing::new(mnemonic.to_seed("")).as_slice(),
        ))
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    fn derive_hardened(&self, index: u32) -> Self {
        let child = (index | HARDENED).to_be_bytes();
        let (tweak, chaincode) = derive_step(
            self.scheme,
            &self.chaincode,
            &[&[0x00], self.secret.as_bytes(), &child],
        );
        Self {
            scheme: self.scheme,
            secret: self.secret + tweak,
            chaincode,
        }
    }

    /// The account key at `m/43'/1899'/0'/9'/0'`.
    pub fn account(&self) -> Self {
        [43, 1899, 0, SIDECHAIN, 0]
            .into_iter()
            .fold(self.clone(), |key, index| key.derive_hardened(index))
    }

    /// This key's xpub, covering every index with this key's scheme.
    pub fn xpub(&self) -> Xpub {
        Xpub {
            key: self.public(),
            legacy: None,
        }
    }

    fn public(&self) -> AccountKey {
        AccountKey {
            scheme: self.scheme,
            pubkey: RistrettoPoint::mul_base(&self.secret),
            chaincode: self.chaincode,
        }
    }

    /// The signing scalar for receive index `index` of this account key.
    pub fn child_secret(&self, index: u32) -> Result<Scalar, Error> {
        Ok(self.secret + self.public().tweak(index)?)
    }
}

/// An account's public point and chain code, under one scheme.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AccountKey {
    scheme: Scheme,
    pubkey: RistrettoPoint,
    chaincode: [u8; 32],
}

impl AccountKey {
    fn tweak(&self, index: u32) -> Result<Scalar, Error> {
        if index & HARDENED != 0 {
            return Err(Error::HardenedIndex(index));
        }
        let (tweak, _) = derive_step(
            self.scheme,
            &self.chaincode,
            &[self.pubkey.compress().as_bytes(), &index.to_be_bytes()],
        );
        Ok(tweak)
    }

    fn address(&self, index: u32) -> Result<Address, Error> {
        let tweak = self.tweak(index)?;
        Ok(Address::from_pubkey(
            &(self.pubkey + RistrettoPoint::mul_base(&tweak)),
        ))
    }

    fn write(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.chaincode);
        bytes.extend_from_slice(self.pubkey.compress().as_bytes());
    }

    fn read(scheme: Scheme, bytes: &[u8]) -> Result<Self, Error> {
        let (chaincode, point) = bytes.split_at(32);
        let pubkey = CompressedRistretto::from_slice(point)
            .map_err(|_| Error::Xpub("bad point length"))?
            .decompress()
            .ok_or(Error::Xpub("not a ristretto point"))?;
        // A placeholder all-zero xpub would make every child key public.
        if pubkey == RistrettoPoint::identity() {
            return Err(Error::Xpub("identity point"));
        }
        Ok(Self {
            scheme,
            pubkey,
            chaincode: chaincode.try_into().expect("32 bytes"),
        })
    }
}

/// The receive addresses of the cold Thunder key: an account key, and
/// optionally the legacy-scheme account key of the same mnemonic for the
/// indexes below a cutover.
///
/// Serialized like a BIP32 xpub: Base58Check with BIP32's 4-byte double
/// SHA-256 checksum, so a mistyped xpub is rejected instead of silently
/// deriving addresses nobody can spend from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Xpub {
    key: AccountKey,
    legacy: Option<Legacy>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Legacy {
    key: AccountKey,
    /// Indexes below this one use `key`.
    below: u32,
}

impl Xpub {
    /// Adds `legacy`'s addresses for the indexes below `below`. `self` must
    /// be a current-scheme xpub and `legacy` a plain legacy one.
    pub fn with_legacy(self, legacy: Xpub, below: u32) -> Result<Self, Error> {
        if self.key.scheme != Scheme::Current || self.legacy.is_some() {
            return Err(Error::Xpub("not a plain current-scheme xpub"));
        }
        if legacy.key.scheme != Scheme::Legacy || legacy.legacy.is_some() {
            return Err(Error::Xpub("not a plain legacy xpub"));
        }
        if below == 0 || below & HARDENED != 0 {
            return Err(Error::Xpub("cutover index out of range"));
        }
        Ok(Self {
            key: self.key,
            legacy: Some(Legacy {
                key: legacy.key,
                below,
            }),
        })
    }

    /// The scheme receive index `index` is derived with.
    pub fn scheme(&self, index: u32) -> Scheme {
        self.key_for(index).scheme
    }

    /// The first index derived with the current scheme, if this xpub has a
    /// legacy part.
    pub fn cutover(&self) -> Option<u32> {
        self.legacy.map(|legacy| legacy.below)
    }

    fn key_for(&self, index: u32) -> &AccountKey {
        match &self.legacy {
            Some(legacy) if index < legacy.below => &legacy.key,
            _ => &self.key,
        }
    }

    /// The receive address at non-hardened `index`.
    pub fn address(&self, index: u32) -> Result<Address, Error> {
        self.key_for(index).address(index)
    }
}

/// Version bytes, as BIP32's mark Bitcoin's xpubs. "thxp" is a legacy-scheme
/// account key; "thx2" a current-scheme one, followed by the cutover index
/// and legacy key if any.
const LEGACY_VERSION: [u8; 4] = *b"thxp";
const VERSION: [u8; 4] = *b"thx2";
const KEY_LEN: usize = 32 + 32;
const PLAIN_LEN: usize = 4 + KEY_LEN;
const WITH_LEGACY_LEN: usize = PLAIN_LEN + 4 + KEY_LEN;

/// BIP32's (and Base58Check's) checksum: double SHA-256, first 4 bytes.
fn checksum(payload: &[u8]) -> [u8; 4] {
    let digest = Sha256::digest(Sha256::digest(payload));
    [digest[0], digest[1], digest[2], digest[3]]
}

impl fmt::Display for Xpub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut bytes = Vec::with_capacity(WITH_LEGACY_LEN + 4);
        bytes.extend_from_slice(match self.key.scheme {
            Scheme::Legacy => &LEGACY_VERSION,
            Scheme::Current => &VERSION,
        });
        self.key.write(&mut bytes);
        if let Some(legacy) = &self.legacy {
            bytes.extend_from_slice(&legacy.below.to_be_bytes());
            legacy.key.write(&mut bytes);
        }
        bytes.extend_from_slice(&checksum(&bytes));
        f.write_str(&bs58::encode(bytes).into_string())
    }
}

impl FromStr for Xpub {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = bs58::decode(s)
            .into_vec()
            .map_err(|_| Error::Xpub("not base58"))?;
        let Some((payload, check)) = bytes.split_last_chunk::<4>() else {
            return Err(Error::Xpub("too short"));
        };
        if payload.len() < 4 {
            return Err(Error::Xpub("too short"));
        }
        if checksum(payload) != *check {
            return Err(Error::Xpub("checksum mismatch: mistyped?"));
        }
        let (version, rest) = payload.split_at(4);
        match (
            <[u8; 4]>::try_from(version).expect("4 bytes"),
            payload.len(),
        ) {
            (LEGACY_VERSION, PLAIN_LEN) => Ok(Self {
                key: AccountKey::read(Scheme::Legacy, rest)?,
                legacy: None,
            }),
            (VERSION, PLAIN_LEN) => Ok(Self {
                key: AccountKey::read(Scheme::Current, rest)?,
                legacy: None,
            }),
            (VERSION, WITH_LEGACY_LEN) => {
                let (key, rest) = rest.split_at(KEY_LEN);
                let (below, legacy) = rest.split_at(4);
                let current = Self {
                    key: AccountKey::read(Scheme::Current, key)?,
                    legacy: None,
                };
                let legacy = Self {
                    key: AccountKey::read(Scheme::Legacy, legacy)?,
                    legacy: None,
                };
                current.with_legacy(
                    legacy,
                    u32::from_be_bytes(below.try_into().expect("4 bytes")),
                )
            }
            (LEGACY_VERSION | VERSION, _) => Err(Error::Xpub("wrong length")),
            _ => Err(Error::Xpub("not a Thunder account xpub")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The public BIP39 test mnemonic. Its current-scheme addresses match
    /// what Thunder's own wallet derives (checked live by the integration
    /// tests); these pin both schemes against regressions.
    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const LEGACY_XPUB: &str = "2if5DyfAoAGDvusYyWEdydrZKiFKUmWGU5LEqLV3gtbdv7tN72Dgz73NfVRTTzTaJzZuyt9T8oykmDLfKa9rkCUXfGfbzENDwju";
    const LEGACY_ADDRESS_1: &str = "2n9MH4oiBFs4sRby3cC8VBaE71Zw";
    const LEGACY_ADDRESS_500: &str = "E115Ufg18DCL9M6jhLsaqfwYje2";
    const CURRENT_XPUB: &str = "2if5DN5AJYJbvotrxnywfuZJU7BZFuPQwbrPHMDSJQiyRq5prFMmoYkafxEXCnEE4NqSrqzh3Y7wE2FS4NSZuJsdLjHVt8ktYN9";
    const CURRENT_ADDRESS_1: &str = "3HUkLrWpbvLCHwCtUmVhewwRxzBv";
    const CURRENT_ADDRESS_500: &str = "42cpZHzp3Ze8j4qHiKRpZNxJyFC3";

    fn xpub(scheme: Scheme) -> Xpub {
        Xpriv::from_mnemonic(scheme, MNEMONIC)
            .unwrap()
            .account()
            .xpub()
    }

    #[test]
    fn known_legacy_xpub_and_addresses() {
        let xpub = xpub(Scheme::Legacy);
        assert_eq!(xpub.to_string(), LEGACY_XPUB);
        assert_eq!(xpub.address(1).unwrap().to_string(), LEGACY_ADDRESS_1);
        assert_eq!(xpub.address(500).unwrap().to_string(), LEGACY_ADDRESS_500);
    }

    #[test]
    fn known_current_xpub_and_addresses() {
        let xpub = xpub(Scheme::Current);
        assert_eq!(xpub.to_string(), CURRENT_XPUB);
        assert_eq!(xpub.address(1).unwrap().to_string(), CURRENT_ADDRESS_1);
        assert_eq!(xpub.address(500).unwrap().to_string(), CURRENT_ADDRESS_500);
    }

    #[test]
    fn xpubs_round_trip_and_reject_typos() {
        let combined = xpub(Scheme::Current)
            .with_legacy(xpub(Scheme::Legacy), 100)
            .unwrap();
        for xpub in [xpub(Scheme::Legacy), xpub(Scheme::Current), combined] {
            let encoded = xpub.to_string();
            assert_eq!(encoded.parse::<Xpub>().unwrap(), xpub);
            for position in [0, encoded.len() / 2, encoded.len() - 1] {
                let mut typo: Vec<char> = encoded.chars().collect();
                typo[position] = if typo[position] == '2' { '3' } else { '2' };
                let typo: String = typo.into_iter().collect();
                assert!(typo.parse::<Xpub>().is_err(), "accepted {typo}");
            }
        }
    }

    #[test]
    fn cutover_picks_the_scheme_by_index() {
        let legacy = xpub(Scheme::Legacy);
        let current = xpub(Scheme::Current);
        let combined = current.with_legacy(legacy, 100).unwrap();
        assert_eq!(combined.cutover(), Some(100));
        assert_eq!(combined.address(1).unwrap().to_string(), LEGACY_ADDRESS_1);
        assert_eq!(combined.address(99).unwrap(), legacy.address(99).unwrap());
        assert_eq!(
            combined.address(100).unwrap(),
            current.address(100).unwrap()
        );
        assert_ne!(legacy.address(100).unwrap(), current.address(100).unwrap());
    }

    #[test]
    fn child_secrets_match_addresses() {
        for scheme in [Scheme::Legacy, Scheme::Current] {
            let account = Xpriv::from_mnemonic(scheme, MNEMONIC).unwrap().account();
            let secret = account.child_secret(7).unwrap();
            assert_eq!(
                Address::from_pubkey(&RistrettoPoint::mul_base(&secret)),
                account.xpub().address(7).unwrap()
            );
        }
    }

    #[test]
    fn with_legacy_rejects_mixed_up_keys() {
        let legacy = xpub(Scheme::Legacy);
        let current = xpub(Scheme::Current);
        assert!(legacy.with_legacy(current, 100).is_err());
        assert!(current.with_legacy(current, 100).is_err());
        assert!(current.with_legacy(legacy, 0).is_err());
    }
}
