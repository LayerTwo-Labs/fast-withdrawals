//! AWS KMS signers. The payout key is `ECC_SECG_P256K1`, signing sighashes
//! with `ECDSA_SHA_256` as digests; the quote key `ECC_NIST_EDWARDS25519`,
//! signing quotes with `ED25519_SHA_512` as raw messages. Every AWS KMS key
//! is HSM-backed.
//!
//! AWS KMS has no integrity checksums like Cloud KMS's CRC32C: the response
//! comes over TLS, and every signature is verified before it's returned.

use std::sync::Arc;

use async_trait::async_trait;
use aws_sdk_kms::{
    error::DisplayErrorContext,
    primitives::Blob,
    types::{MessageType, SigningAlgorithmSpec},
};
use bitcoin::secp256k1::ecdsa;

use crate::{Error, QuoteSigner, TxSigner, checked_ecdsa, checked_ed25519, spki};

/// An AWS KMS client, configured as [`fastwithdraw_aws::sdk_config`] says:
/// credentials from the environment, ring TLS, bounded calls.
pub async fn aws_kms_client() -> aws_sdk_kms::Client {
    aws_sdk_kms::Client::new(&fastwithdraw_aws::sdk_config().await)
}

/// The two KMS calls the signers make, so tests can stand in for KMS.
#[async_trait]
trait Kms: Send + Sync {
    /// The key's DER SubjectPublicKeyInfo.
    async fn public_key(&self, key_id: &str) -> Result<Vec<u8>, Error>;

    async fn sign(
        &self,
        key_id: &str,
        message: &[u8],
        message_type: MessageType,
        algorithm: SigningAlgorithmSpec,
    ) -> Result<Vec<u8>, Error>;
}

fn kms_error(err: impl std::error::Error) -> Error {
    Error::Kms(DisplayErrorContext(err).to_string())
}

#[async_trait]
impl Kms for aws_sdk_kms::Client {
    async fn public_key(&self, key_id: &str) -> Result<Vec<u8>, Error> {
        let response = self
            .get_public_key()
            .key_id(key_id)
            .send()
            .await
            .map_err(kms_error)?;
        response
            .public_key()
            .map(|key| key.as_ref().to_vec())
            .ok_or_else(|| Error::PublicKey("KMS returned no public key".to_owned()))
    }

    async fn sign(
        &self,
        key_id: &str,
        message: &[u8],
        message_type: MessageType,
        algorithm: SigningAlgorithmSpec,
    ) -> Result<Vec<u8>, Error> {
        let response = aws_sdk_kms::Client::sign(self)
            .key_id(key_id)
            .message(Blob::new(message))
            .message_type(message_type)
            .signing_algorithm(algorithm)
            .send()
            .await
            .map_err(kms_error)?;
        response
            .signature()
            .map(|signature| signature.as_ref().to_vec())
            .ok_or(Error::InvalidSignature)
    }
}

/// Key IDs and key ARNs name one key for good. An alias can be pointed at
/// another key, which for the payout key would move the wallet's address.
fn check_key_id(key_id: &str) -> Result<(), Error> {
    if key_id.starts_with("alias/") || key_id.contains(":alias/") {
        return Err(Error::Kms(
            "name the key by its ID or ARN, not an alias".to_owned(),
        ));
    }
    Ok(())
}

/// Signs sighashes with an AWS KMS secp256k1 key.
pub struct AwsKmsTxSigner {
    kms: Arc<dyn Kms>,
    key_id: String,
    public: bitcoin::CompressedPublicKey,
}

impl AwsKmsTxSigner {
    /// `key_id` is the key's ID or ARN.
    pub async fn new(client: aws_sdk_kms::Client, key_id: String) -> Result<Self, Error> {
        Self::with_kms(Arc::new(client), key_id).await
    }

    async fn with_kms(kms: Arc<dyn Kms>, key_id: String) -> Result<Self, Error> {
        check_key_id(&key_id)?;
        let public = spki::secp256k1(&kms.public_key(&key_id).await?)?;
        Ok(Self {
            kms,
            key_id,
            public: bitcoin::CompressedPublicKey(public),
        })
    }
}

#[async_trait]
impl TxSigner for AwsKmsTxSigner {
    fn public_key(&self) -> bitcoin::CompressedPublicKey {
        self.public
    }

    async fn sign_digest(&self, digest: [u8; 32]) -> Result<ecdsa::Signature, Error> {
        let der = self
            .kms
            .sign(
                &self.key_id,
                &digest,
                MessageType::Digest,
                SigningAlgorithmSpec::EcdsaSha256,
            )
            .await?;
        let signature = ecdsa::Signature::from_der(&der).map_err(|_| Error::InvalidSignature)?;
        checked_ecdsa(signature, digest, &self.public.0)
    }
}

/// Signs quotes with an AWS KMS Ed25519 key.
pub struct AwsKmsQuoteSigner {
    kms: Arc<dyn Kms>,
    key_id: String,
    public: ed25519_dalek::VerifyingKey,
}

impl AwsKmsQuoteSigner {
    /// `key_id` is the key's ID or ARN.
    pub async fn new(client: aws_sdk_kms::Client, key_id: String) -> Result<Self, Error> {
        Self::with_kms(Arc::new(client), key_id).await
    }

    async fn with_kms(kms: Arc<dyn Kms>, key_id: String) -> Result<Self, Error> {
        check_key_id(&key_id)?;
        let public = spki::ed25519(&kms.public_key(&key_id).await?)?;
        Ok(Self {
            kms,
            key_id,
            public,
        })
    }
}

#[async_trait]
impl QuoteSigner for AwsKmsQuoteSigner {
    fn public_key(&self) -> ed25519_dalek::VerifyingKey {
        self.public
    }

    async fn sign(&self, message: &[u8]) -> Result<ed25519_dalek::Signature, Error> {
        let raw = self
            .kms
            .sign(
                &self.key_id,
                message,
                MessageType::Raw,
                SigningAlgorithmSpec::Ed25519Sha512,
            )
            .await?;
        let signature =
            ed25519_dalek::Signature::from_slice(&raw).map_err(|_| Error::InvalidSignature)?;
        checked_ed25519(signature, message, &self.public)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
    use ed25519_dalek::Signer as _;

    use super::*;

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    enum Fault {
        #[default]
        None,
        /// Returns the high-S form of a valid signature.
        HighS,
        /// Signs with a different key than the published one.
        WrongKey,
        /// Publishes the other key type under every key ID.
        WrongAlgorithm,
    }

    /// A fake KMS holding a secp256k1 key at `secp` and an Ed25519 key at
    /// `ed`. It refuses requests a real one would: a mismatched message type
    /// or algorithm.
    struct FakeKms {
        secp: SecretKey,
        ed: ed25519_dalek::SigningKey,
        fault: Fault,
    }

    impl FakeKms {
        fn new(fault: Fault) -> Arc<Self> {
            Arc::new(Self {
                secp: SecretKey::from_slice(&[3; 32]).unwrap(),
                ed: ed25519_dalek::SigningKey::from_bytes(&[4; 32]),
                fault,
            })
        }

        fn secp_der(&self) -> Vec<u8> {
            spki::secp256k1_der(&self.secp.public_key(&Secp256k1::new()))
        }

        fn ed_der(&self) -> Vec<u8> {
            spki::ed25519_der(&self.ed.verifying_key())
        }
    }

    #[async_trait]
    impl Kms for FakeKms {
        async fn public_key(&self, key_id: &str) -> Result<Vec<u8>, Error> {
            let secp = key_id == "secp";
            Ok(match (secp, self.fault == Fault::WrongAlgorithm) {
                (true, false) | (false, true) => self.secp_der(),
                (false, false) | (true, true) => self.ed_der(),
            })
        }

        async fn sign(
            &self,
            key_id: &str,
            message: &[u8],
            message_type: MessageType,
            algorithm: SigningAlgorithmSpec,
        ) -> Result<Vec<u8>, Error> {
            match key_id {
                "secp" => {
                    assert_eq!(message_type, MessageType::Digest);
                    assert_eq!(algorithm, SigningAlgorithmSpec::EcdsaSha256);
                    let digest: [u8; 32] = message.try_into().unwrap();
                    let key = match self.fault {
                        Fault::WrongKey => SecretKey::from_slice(&[5; 32]).unwrap(),
                        _ => self.secp,
                    };
                    let mut signature =
                        Secp256k1::new().sign_ecdsa(&Message::from_digest(digest), &key);
                    if self.fault == Fault::HighS {
                        signature = high_s(&signature);
                    }
                    Ok(signature.serialize_der().to_vec())
                }
                _ => {
                    assert_eq!(message_type, MessageType::Raw);
                    assert_eq!(algorithm, SigningAlgorithmSpec::Ed25519Sha512);
                    let key = match self.fault {
                        Fault::WrongKey => ed25519_dalek::SigningKey::from_bytes(&[6; 32]),
                        _ => self.ed.clone(),
                    };
                    Ok(key.sign(message).to_bytes().to_vec())
                }
            }
        }
    }

    /// The high-S twin of a low-S signature: `(r, n - s)`.
    fn high_s(signature: &ecdsa::Signature) -> ecdsa::Signature {
        const N: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        let mut compact = signature.serialize_compact();
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut digit = i16::from(N[i]) - i16::from(compact[32 + i]) - borrow;
            borrow = i16::from(digit < 0);
            if digit < 0 {
                digit += 256;
            }
            compact[32 + i] = u8::try_from(digit).unwrap();
        }
        ecdsa::Signature::from_compact(&compact).unwrap()
    }

    async fn tx_signer(fault: Fault) -> Result<AwsKmsTxSigner, Error> {
        AwsKmsTxSigner::with_kms(FakeKms::new(fault), "secp".to_owned()).await
    }

    async fn quote_signer(fault: Fault) -> Result<AwsKmsQuoteSigner, Error> {
        AwsKmsQuoteSigner::with_kms(FakeKms::new(fault), "ed".to_owned()).await
    }

    #[tokio::test]
    async fn tx_signer_signs_and_verifies() {
        let signer = tx_signer(Fault::None).await.unwrap();
        let expected = SecretKey::from_slice(&[3; 32])
            .unwrap()
            .public_key(&Secp256k1::new());
        assert_eq!(signer.public_key().0, expected);
        let signature = signer.sign_digest([6; 32]).await.unwrap();
        Secp256k1::new()
            .verify_ecdsa(&Message::from_digest([6; 32]), &signature, &expected)
            .unwrap();
    }

    #[tokio::test]
    async fn tx_signer_normalizes_high_s() {
        let signer = tx_signer(Fault::HighS).await.unwrap();
        let signature = signer.sign_digest([7; 32]).await.unwrap();
        let mut normalized = signature;
        normalized.normalize_s();
        assert_eq!(signature, normalized);
    }

    #[tokio::test]
    async fn tx_signer_rejects_foreign_key() {
        let signer = tx_signer(Fault::WrongKey).await.unwrap();
        assert!(matches!(
            signer.sign_digest([9; 32]).await,
            Err(Error::InvalidSignature)
        ));
    }

    #[tokio::test]
    async fn tx_signer_rejects_wrong_algorithm() {
        assert!(matches!(
            tx_signer(Fault::WrongAlgorithm).await,
            Err(Error::PublicKey(_))
        ));
    }

    #[tokio::test]
    async fn quote_signer_signs_and_verifies() {
        let signer = quote_signer(Fault::None).await.unwrap();
        assert_eq!(
            signer.public_key(),
            ed25519_dalek::SigningKey::from_bytes(&[4; 32]).verifying_key()
        );
        signer.sign(b"quote").await.unwrap();
    }

    #[tokio::test]
    async fn quote_signer_rejects_foreign_key() {
        let signer = quote_signer(Fault::WrongKey).await.unwrap();
        assert!(matches!(
            signer.sign(b"quote").await,
            Err(Error::InvalidSignature)
        ));
    }

    #[tokio::test]
    async fn quote_signer_rejects_wrong_algorithm() {
        assert!(matches!(
            quote_signer(Fault::WrongAlgorithm).await,
            Err(Error::PublicKey(_))
        ));
    }

    #[tokio::test]
    async fn aliases_are_refused() {
        for alias in [
            "alias/payout",
            "arn:aws:kms:eu-north-1:111122223333:alias/payout",
        ] {
            let result =
                AwsKmsTxSigner::with_kms(FakeKms::new(Fault::None), alias.to_owned()).await;
            assert!(matches!(result, Err(Error::Kms(_))), "{alias}");
        }
    }

    /// Against real AWS KMS, with credentials and region from the
    /// environment:
    ///
    ///     FASTWITHDRAW_AWS_KMS_TX_KEY=arn:aws:kms:...:key/... \
    ///     FASTWITHDRAW_AWS_KMS_QUOTE_KEY=arn:aws:kms:...:key/... \
    ///     cargo test -p fastwithdraw-signer --features aws-kms -- --ignored real_aws_kms
    #[tokio::test]
    #[ignore = "needs AWS KMS keys and credentials"]
    async fn real_aws_kms() {
        let client = aws_kms_client().await;
        let tx_key =
            std::env::var("FASTWITHDRAW_AWS_KMS_TX_KEY").expect("FASTWITHDRAW_AWS_KMS_TX_KEY");
        let signer = AwsKmsTxSigner::new(client.clone(), tx_key).await.unwrap();
        // Enough signatures that some come back high-S.
        for byte in 0..8 {
            signer.sign_digest([byte; 32]).await.unwrap();
        }
        let quote_key = std::env::var("FASTWITHDRAW_AWS_KMS_QUOTE_KEY")
            .expect("FASTWITHDRAW_AWS_KMS_QUOTE_KEY");
        let signer = AwsKmsQuoteSigner::new(client, quote_key).await.unwrap();
        signer
            .sign(b"fastwithdraw real AWS KMS test")
            .await
            .unwrap();
    }
}
