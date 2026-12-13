//! Strict ordinary version-zero XCI admission and authenticated trimming inputs.
//!
//! This module owns the per-invocation public verification key and the bounded
//! reads used to authenticate a card header. It does not persist key material
//! or relax the existing conversion and recognition profiles.

use crate::inspection::CancellationHandle;
use crate::operation::OperationFailureCode;
use rsa::pkcs1::{DecodeRsaPublicKey, EncodeRsaPublicKey};
use rsa::pkcs8::{DecodePublicKey, EncodePublicKey};
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, Pkcs1v15Sign, RsaPublicKey};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const MAX_VERIFICATION_KEY_BYTES: u64 = 16 * 1024;
const RSA_MODULUS_BYTES: usize = 256;
const RSA_EXPONENT: u32 = 65_537;
const EXPECTED_MODULUS_SHA256: &str =
    "95ba3d476078cc5af2ff41a8545daa1d4346cc67d4694914b6ddd3cd6d81ccf3";
const EXPECTED_SPKI_SHA256: &str =
    "03234160223d4e9d2eca7a7481b4c761324d8bb4b84fb47f980c6ba87335e443";

/// Reads the file length observed before parsing without probing past that bound.
fn read_bounded_key_bytes(
    reader: &mut impl Read,
    observed_size: u64,
) -> Result<Vec<u8>, OperationFailureCode> {
    if observed_size == 0 || observed_size > MAX_VERIFICATION_KEY_BYTES {
        return Err(OperationFailureCode::XciVerificationKeyMalformed);
    }
    let size = usize::try_from(observed_size)
        .map_err(|_| OperationFailureCode::XciVerificationKeyMalformed)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| OperationFailureCode::ResourceLimitExceeded)?;
    bytes.resize(size, 0);
    reader
        .read_exact(&mut bytes)
        .map_err(|_| OperationFailureCode::XciVerificationKeyChanged)?;
    Ok(bytes)
}

/// One XCI trim request. The key path is read for this invocation and is never
/// included in a plan snapshot or persisted history record.
pub struct XciTrimRequest {
    source: PathBuf,
    destination: PathBuf,
    workspace: PathBuf,
    verification_key: PathBuf,
}

impl XciTrimRequest {
    /// Creates a request for one XCI source and its required publication paths.
    pub fn new(
        source: impl Into<PathBuf>,
        destination: impl Into<PathBuf>,
        workspace: impl Into<PathBuf>,
        verification_key: impl Into<PathBuf>,
    ) -> Self {
        Self {
            source: source.into(),
            destination: destination.into(),
            workspace: workspace.into(),
            verification_key: verification_key.into(),
        }
    }

    pub(crate) fn source(&self) -> &Path {
        &self.source
    }

    pub(crate) fn destination(&self) -> &Path {
        &self.destination
    }

    pub(crate) fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub(crate) fn verification_key(&self) -> &Path {
        &self.verification_key
    }
}

impl fmt::Debug for XciTrimRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XciTrimRequest")
            .field("source", &self.source)
            .field("destination", &self.destination)
            .field("workspace", &self.workspace)
            .field("verification_key", &"[provided per invocation]")
            .finish()
    }
}

/// The fixed production verification identity after one bounded key read.
/// The value is immutable and is bound directly to the in-memory operation plan.
pub(crate) struct XciVerificationKey {
    key: RsaPublicKey,
}

impl XciVerificationKey {
    fn read_fixed(path: &Path) -> Result<Self, OperationFailureCode> {
        let canonical = fs::canonicalize(path)
            .map_err(|_| OperationFailureCode::XciVerificationKeyUnavailable)?;
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        options.custom_flags(libc::O_NONBLOCK);
        let mut file = options
            .open(&canonical)
            .map_err(|_| OperationFailureCode::XciVerificationKeyUnavailable)?;
        let before = file
            .metadata()
            .map_err(|_| OperationFailureCode::XciVerificationKeyUnavailable)?;
        if !before.file_type().is_file()
            || before.len() == 0
            || before.len() > MAX_VERIFICATION_KEY_BYTES
        {
            return Err(OperationFailureCode::XciVerificationKeyMalformed);
        }
        let identity = crate::file_identity::handle_identity(&file)
            .ok_or(OperationFailureCode::UnsupportedCapability)?;
        if crate::file_identity::followed_path_identity(&canonical) != Some(identity) {
            return Err(OperationFailureCode::XciVerificationKeyChanged);
        }
        let before_snapshot = crate::file_identity::file_snapshot(&before, Some(identity));
        let bytes = read_bounded_key_bytes(&mut file, before.len())?;
        let after = file
            .metadata()
            .map_err(|_| OperationFailureCode::XciVerificationKeyChanged)?;
        let after_identity = crate::file_identity::handle_identity(&file)
            .ok_or(OperationFailureCode::XciVerificationKeyChanged)?;
        if crate::file_identity::file_snapshot(&after, Some(after_identity)) != before_snapshot
            || after_identity != identity
            || crate::file_identity::followed_path_identity(&canonical) != Some(identity)
        {
            return Err(OperationFailureCode::XciVerificationKeyChanged);
        }
        Self::parse(&bytes, true)
    }

    fn parse(bytes: &[u8], require_fixed_identity: bool) -> Result<Self, OperationFailureCode> {
        let (key, canonical_der) = parse_complete_public_key(bytes)?;
        if key.size() != RSA_MODULUS_BYTES
            || key.n().bits() != RSA_MODULUS_BYTES * 8
            || key.e() != &BigUint::from(RSA_EXPONENT)
        {
            return Err(OperationFailureCode::XciVerificationKeyMalformed);
        }
        if require_fixed_identity {
            let mut modulus = [0_u8; RSA_MODULUS_BYTES];
            let value = key.n().to_bytes_be();
            if value.len() != modulus.len() {
                return Err(OperationFailureCode::XciVerificationKeyMalformed);
            }
            modulus.copy_from_slice(&value);
            let modulus_digest = hex(&Sha256::digest(modulus));
            let spki_digest = hex(&Sha256::digest(&canonical_der));
            if modulus_digest != EXPECTED_MODULUS_SHA256 || spki_digest != EXPECTED_SPKI_SHA256 {
                return Err(OperationFailureCode::XciVerificationKeyIdentityMismatch);
            }
        }
        Ok(Self { key })
    }

    fn verify_header(&self, signature: &[u8], header: &[u8]) -> bool {
        if signature.len() != RSA_MODULUS_BYTES || header.len() != 0x100 {
            return false;
        }
        self.key
            .verify(
                Pkcs1v15Sign::new::<Sha256>(),
                &Sha256::digest(header),
                signature,
            )
            .is_ok()
    }

    #[cfg(test)]
    pub(crate) fn for_test(key: &RsaPublicKey) -> Self {
        Self { key: key.clone() }
    }
}

enum PublicKeyEncoding {
    SpkiPem,
    Pkcs1Pem,
    Pkcs1Der,
}

fn parse_complete_public_key(
    bytes: &[u8],
) -> Result<(RsaPublicKey, Vec<u8>), OperationFailureCode> {
    let (der, encoding) = match pem_object(bytes)? {
        Some((der, encoding)) => (der, encoding),
        None => {
            let spki = RsaPublicKey::from_public_key_der(bytes);
            if let Ok(key) = spki {
                let canonical = key
                    .to_public_key_der()
                    .map_err(|_| OperationFailureCode::XciVerificationKeyMalformed)?;
                if canonical.as_bytes() != bytes {
                    return Err(OperationFailureCode::XciVerificationKeyMalformed);
                }
                return Ok((key, canonical.as_bytes().to_vec()));
            }
            let key = RsaPublicKey::from_pkcs1_der(bytes)
                .map_err(|_| OperationFailureCode::XciVerificationKeyMalformed)?;
            let canonical = key
                .to_pkcs1_der()
                .map_err(|_| OperationFailureCode::XciVerificationKeyMalformed)?;
            if canonical.as_bytes() != bytes {
                return Err(OperationFailureCode::XciVerificationKeyMalformed);
            }
            (bytes.to_vec(), PublicKeyEncoding::Pkcs1Der)
        }
    };

    let key = match encoding {
        PublicKeyEncoding::SpkiPem => RsaPublicKey::from_public_key_der(&der)
            .map_err(|_| OperationFailureCode::XciVerificationKeyMalformed)?,
        PublicKeyEncoding::Pkcs1Pem | PublicKeyEncoding::Pkcs1Der => {
            RsaPublicKey::from_pkcs1_der(&der)
                .map_err(|_| OperationFailureCode::XciVerificationKeyMalformed)?
        }
    };
    let canonical_spki = key
        .to_public_key_der()
        .map_err(|_| OperationFailureCode::XciVerificationKeyMalformed)?;
    let canonical = match encoding {
        PublicKeyEncoding::SpkiPem => {
            if canonical_spki.as_bytes() != der {
                return Err(OperationFailureCode::XciVerificationKeyMalformed);
            }
            canonical_spki.as_bytes().to_vec()
        }
        PublicKeyEncoding::Pkcs1Pem | PublicKeyEncoding::Pkcs1Der => {
            let pkcs1 = key
                .to_pkcs1_der()
                .map_err(|_| OperationFailureCode::XciVerificationKeyMalformed)?;
            if pkcs1.as_bytes() != der {
                return Err(OperationFailureCode::XciVerificationKeyMalformed);
            }
            canonical_spki.as_bytes().to_vec()
        }
    };
    Ok((key, canonical))
}

fn pem_object(bytes: &[u8]) -> Result<Option<(Vec<u8>, PublicKeyEncoding)>, OperationFailureCode> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Ok(None);
    };
    let (begin, end, encoding) = if text.starts_with("-----BEGIN PUBLIC KEY-----") {
        (
            "-----BEGIN PUBLIC KEY-----",
            "-----END PUBLIC KEY-----",
            PublicKeyEncoding::SpkiPem,
        )
    } else if text.starts_with("-----BEGIN RSA PUBLIC KEY-----") {
        (
            "-----BEGIN RSA PUBLIC KEY-----",
            "-----END RSA PUBLIC KEY-----",
            PublicKeyEncoding::Pkcs1Pem,
        )
    } else if text.contains("-----BEGIN ") || text.contains("-----END ") {
        return Err(OperationFailureCode::XciVerificationKeyMalformed);
    } else {
        return Ok(None);
    };
    let body = text
        .strip_prefix(begin)
        .ok_or(OperationFailureCode::XciVerificationKeyMalformed)?;
    let body = body
        .strip_prefix("\r\n")
        .or_else(|| body.strip_prefix('\n'))
        .or_else(|| body.strip_prefix('\r'))
        .ok_or(OperationFailureCode::XciVerificationKeyMalformed)?;
    let (encoded, trailing) = body
        .split_once(end)
        .ok_or(OperationFailureCode::XciVerificationKeyMalformed)?;
    if !trailing.bytes().all(|byte| matches!(byte, b'\r' | b'\n')) || encoded.contains("-----") {
        return Err(OperationFailureCode::XciVerificationKeyMalformed);
    }
    let encoded = encoded
        .bytes()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect::<Vec<_>>();
    let der = decode_base64(&encoded)?;
    Ok(Some((der, encoding)))
}

fn decode_base64(input: &[u8]) -> Result<Vec<u8>, OperationFailureCode> {
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return Err(OperationFailureCode::XciVerificationKeyMalformed);
    }
    let decoded_length = input
        .len()
        .checked_div(4)
        .and_then(|groups| groups.checked_mul(3))
        .and_then(|length| {
            length.checked_sub(input.iter().rev().take_while(|byte| **byte == b'=').count())
        })
        .ok_or(OperationFailureCode::XciVerificationKeyMalformed)?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(decoded_length)
        .map_err(|_| OperationFailureCode::ResourceLimitExceeded)?;
    let chunks = input.as_chunks::<4>().0;
    for (group_index, chunk) in chunks.iter().enumerate() {
        let final_group = group_index + 1 == chunks.len();
        let a = base64_digit(chunk[0]).ok_or(OperationFailureCode::XciVerificationKeyMalformed)?;
        let b = base64_digit(chunk[1]).ok_or(OperationFailureCode::XciVerificationKeyMalformed)?;
        let c = if chunk[2] == b'=' {
            if !final_group || chunk[3] != b'=' || b & 0x0f != 0 {
                return Err(OperationFailureCode::XciVerificationKeyMalformed);
            }
            0
        } else {
            base64_digit(chunk[2]).ok_or(OperationFailureCode::XciVerificationKeyMalformed)?
        };
        let d = if chunk[3] == b'=' {
            if !final_group || (chunk[2] != b'=' && c & 0x03 != 0) {
                return Err(OperationFailureCode::XciVerificationKeyMalformed);
            }
            0
        } else {
            base64_digit(chunk[3]).ok_or(OperationFailureCode::XciVerificationKeyMalformed)?
        };
        output.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            output.push((b << 4) | (c >> 2));
        }
        if chunk[3] != b'=' {
            output.push((c << 6) | d);
        }
    }
    if output.len() != decoded_length {
        return Err(OperationFailureCode::XciVerificationKeyMalformed);
    }
    Ok(output)
}

fn base64_digit(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

/// A reader that checks cancellation at every parser read and seek.
pub(crate) struct CancellationReader<'a, R> {
    inner: &'a mut R,
    cancellation: &'a CancellationHandle,
}

impl<'a, R> CancellationReader<'a, R> {
    pub(crate) fn new(inner: &'a mut R, cancellation: &'a CancellationHandle) -> Self {
        Self {
            inner,
            cancellation,
        }
    }

    fn check(&self) -> io::Result<()> {
        if self.cancellation.is_cancelled() {
            Err(io::Error::other("cancelled"))
        } else {
            Ok(())
        }
    }
}

impl<R: Read> Read for CancellationReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        self.inner.read(buffer)
    }
}

impl<R: Seek> Seek for CancellationReader<'_, R> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.check()?;
        self.inner.seek(position)
    }
}

pub(crate) fn load_fixed_verification_key(
    path: &Path,
) -> Result<XciVerificationKey, OperationFailureCode> {
    XciVerificationKey::read_fixed(path)
}

pub(crate) fn verify_card_signature<R: Read + Seek>(
    reader: &mut R,
    length: u64,
    key: &XciVerificationKey,
    cancellation: &CancellationHandle,
) -> Result<(), OperationFailureCode> {
    if length < 0x200 {
        return Err(OperationFailureCode::InvalidXciImage);
    }
    let mut header = [0_u8; 0x200];
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| cancelled_or(OperationFailureCode::SourceUnavailable, cancellation))?;
    reader
        .read_exact(&mut header)
        .map_err(|_| cancelled_or(OperationFailureCode::SourceChanged, cancellation))?;
    if cancellation.is_cancelled() {
        return Err(OperationFailureCode::Cancelled);
    }
    if !key.verify_header(&header[..0x100], &header[0x100..]) {
        return Err(OperationFailureCode::InvalidXciImage);
    }
    Ok(())
}

pub(crate) fn scan_discarded_suffix<R: Read + Seek>(
    reader: &mut R,
    start: u64,
    end: u64,
    cancellation: &CancellationHandle,
) -> Result<(), OperationFailureCode> {
    reader
        .seek(SeekFrom::Start(start))
        .map_err(|_| cancelled_or(OperationFailureCode::SourceChanged, cancellation))?;
    let mut remaining = end
        .checked_sub(start)
        .ok_or(OperationFailureCode::InvalidXciImage)?;
    let mut buffer = [0_u8; 64 * 1024];
    while remaining > 0 {
        if cancellation.is_cancelled() {
            return Err(OperationFailureCode::Cancelled);
        }
        let count = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| OperationFailureCode::ResourceLimitExceeded)?;
        reader
            .read_exact(&mut buffer[..count])
            .map_err(|_| cancelled_or(OperationFailureCode::SourceChanged, cancellation))?;
        if buffer[..count].iter().any(|byte| *byte != 0xff) {
            return Err(OperationFailureCode::InvalidXciImage);
        }
        remaining -= count as u64;
    }
    Ok(())
}

pub(crate) fn hash_prefix<R: Read + Seek>(
    reader: &mut R,
    length: u64,
    cancellation: &CancellationHandle,
) -> Result<crate::Sha256Digest, OperationFailureCode> {
    if cancellation.is_cancelled() {
        return Err(OperationFailureCode::Cancelled);
    }
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| cancelled_or(OperationFailureCode::SourceChanged, cancellation))?;
    let mut remaining = length;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    while remaining > 0 {
        if cancellation.is_cancelled() {
            return Err(OperationFailureCode::Cancelled);
        }
        let count = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| OperationFailureCode::ResourceLimitExceeded)?;
        reader
            .read_exact(&mut buffer[..count])
            .map_err(|_| cancelled_or(OperationFailureCode::SourceChanged, cancellation))?;
        if cancellation.is_cancelled() {
            return Err(OperationFailureCode::Cancelled);
        }
        hasher.update(&buffer[..count]);
        remaining -= count as u64;
    }
    if cancellation.is_cancelled() {
        return Err(OperationFailureCode::Cancelled);
    }
    Ok(crate::Sha256Digest::from_bytes(hasher.finalize().into()))
}

#[cfg(target_os = "macos")]
pub(crate) fn validate_profile<R: Read + Seek>(
    reader: &mut R,
    length: u64,
    cancellation: &CancellationHandle,
) -> Result<u64, OperationFailureCode> {
    let mut cancellable = CancellationReader::new(reader, cancellation);
    crate::recognition::inspect_xci_for_trimming(&mut cancellable, length).map_err(|error| {
        if cancellation.is_cancelled() {
            OperationFailureCode::Cancelled
        } else {
            match error.code() {
                crate::ContentRecognitionErrorCode::InputUnavailable
                | crate::ContentRecognitionErrorCode::TruncatedInput
                | crate::ContentRecognitionErrorCode::MalformedInput => {
                    OperationFailureCode::InvalidXciImage
                }
                crate::ContentRecognitionErrorCode::UnsupportedStructure => {
                    OperationFailureCode::UnsupportedXciProfile
                }
                crate::ContentRecognitionErrorCode::LimitExceeded
                | crate::ContentRecognitionErrorCode::ResourceLimitExceeded => {
                    OperationFailureCode::ResourceLimitExceeded
                }
            }
        }
    })
}

fn cancelled_or(
    failure: OperationFailureCode,
    cancellation: &CancellationHandle,
) -> OperationFailureCode {
    if cancellation.is_cancelled() {
        OperationFailureCode::Cancelled
    } else {
        failure
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_VERIFICATION_KEY_BYTES, OperationFailureCode, XciVerificationKey,
        parse_complete_public_key, verify_card_signature,
    };
    use crate::inspection::CancellationHandle;
    use rsa::Pkcs1v15Sign;
    use rsa::pkcs1::EncodeRsaPublicKey;
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use sha2::{Digest, Sha256};
    use std::io::{self, Cursor, Read, Seek, SeekFrom};

    #[test]
    fn verification_key_reader_does_not_read_past_the_limit() {
        let limit = usize::try_from(MAX_VERIFICATION_KEY_BYTES).expect("key limit fits usize");
        let mut reader = Cursor::new(vec![0xA5; limit + 1]);
        let bytes = super::read_bounded_key_bytes(&mut reader, MAX_VERIFICATION_KEY_BYTES)
            .expect("read exactly the observed maximum size");
        assert_eq!(bytes.len(), limit);
        assert_eq!(reader.position(), MAX_VERIFICATION_KEY_BYTES);
    }

    #[test]
    fn verification_key_reader_rejects_oversized_length_before_reading() {
        let mut reader = Cursor::new(vec![0xA5; 2]);
        assert_eq!(
            super::read_bounded_key_bytes(&mut reader, MAX_VERIFICATION_KEY_BYTES + 1),
            Err(OperationFailureCode::XciVerificationKeyMalformed)
        );
        assert_eq!(reader.position(), 0);
    }

    struct CancelAfterRead<'a> {
        inner: Cursor<Vec<u8>>,
        cancellation: &'a CancellationHandle,
        max_read: usize,
    }

    impl Read for CancelAfterRead<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let read_length = buffer.len().min(self.max_read);
            let count = self.inner.read(&mut buffer[..read_length])?;
            self.cancellation.cancel();
            Ok(count)
        }
    }

    impl Seek for CancelAfterRead<'_> {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.inner.seek(position)
        }
    }

    #[test]
    fn cancellation_reader_returns_a_non_retryable_error_after_a_partial_read() {
        let cancellation = CancellationHandle::new();
        let mut inner = CancelAfterRead {
            inner: Cursor::new(vec![1, 2, 3, 4]),
            cancellation: &cancellation,
            max_read: 2,
        };
        let mut reader = super::CancellationReader::new(&mut inner, &cancellation);
        let mut buffer = [0; 4];

        let error = reader
            .read_exact(&mut buffer)
            .expect_err("cancellation interrupts fill");

        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(&buffer[..2], &[1, 2]);
        assert_eq!(inner.inner.position(), 2);
    }

    #[test]
    fn hash_prefix_observes_cancellation_during_its_final_read() {
        let cancellation = CancellationHandle::new();
        let mut reader = CancelAfterRead {
            inner: Cursor::new(vec![0x5a; 4]),
            cancellation: &cancellation,
            max_read: usize::MAX,
        };

        assert_eq!(
            super::hash_prefix(&mut reader, 4, &cancellation),
            Err(OperationFailureCode::Cancelled)
        );
        assert_eq!(reader.inner.position(), 4);
    }

    #[test]
    fn hash_prefix_observes_cancellation_between_consecutive_reads_without_a_seek() {
        let chunk_length = 64 * 1024;
        let cancellation = CancellationHandle::new();
        let mut reader = CancelAfterRead {
            inner: Cursor::new(vec![0x5a; chunk_length + 1]),
            cancellation: &cancellation,
            max_read: usize::MAX,
        };

        assert_eq!(
            super::hash_prefix(
                &mut reader,
                u64::try_from(chunk_length + 1).expect("hash length fits u64"),
                &cancellation,
            ),
            Err(OperationFailureCode::Cancelled)
        );
        assert_eq!(reader.inner.position(), chunk_length as u64);
    }

    fn encoded_forms() -> Vec<Vec<u8>> {
        let key = crate::test_synthetic_verification::keys()
            .anchor
            .to_public_key();
        vec![
            key.to_public_key_pem(LineEnding::LF)
                .expect("encode SPKI PEM")
                .into_bytes(),
            key.to_pkcs1_pem(LineEnding::LF)
                .expect("encode PKCS#1 PEM")
                .into_bytes(),
            key.to_public_key_der()
                .expect("encode SPKI DER")
                .as_bytes()
                .to_vec(),
            key.to_pkcs1_der()
                .expect("encode PKCS#1 DER")
                .as_bytes()
                .to_vec(),
        ]
    }

    #[test]
    fn accepts_exactly_the_four_public_key_encodings() {
        for encoded in encoded_forms() {
            assert!(parse_complete_public_key(&encoded).is_ok());
        }
    }

    #[test]
    fn rejects_extra_objects_and_trailing_non_whitespace() {
        for mut encoded in encoded_forms() {
            if std::str::from_utf8(&encoded).is_ok() {
                encoded.extend_from_slice(
                    b"\n-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----\n",
                );
            } else {
                encoded.extend_from_slice(b"garbage");
            }
            assert!(parse_complete_public_key(&encoded).is_err());
        }
    }

    #[test]
    fn production_key_parser_does_not_accept_a_synthetic_identity() {
        let encoded = encoded_forms().pop().expect("one public encoding");
        assert!(XciVerificationKey::parse(&encoded, true).is_err());
    }

    #[test]
    fn rejects_private_keys_certificates_and_noncanonical_der_suffixes() {
        let key = crate::test_synthetic_verification::keys()
            .anchor
            .to_public_key();
        let private = crate::test_synthetic_verification::keys()
            .anchor
            .to_pkcs8_pem(LineEnding::LF)
            .expect("encode synthetic private key");
        assert!(parse_complete_public_key(private.as_bytes()).is_err());

        let public_pem = key
            .to_public_key_pem(LineEnding::LF)
            .expect("encode synthetic public key");
        let certificate_label = public_pem
            .replace("BEGIN PUBLIC KEY", "BEGIN CERTIFICATE")
            .replace("END PUBLIC KEY", "END CERTIFICATE");
        assert!(parse_complete_public_key(certificate_label.as_bytes()).is_err());

        let mut der = key
            .to_public_key_der()
            .expect("encode synthetic SPKI DER")
            .as_bytes()
            .to_vec();
        der.push(0);
        assert!(parse_complete_public_key(&der).is_err());
    }

    #[test]
    fn key_file_read_is_bounded_and_requires_a_regular_file() {
        let directory = tempfile::tempdir().expect("create key test directory");
        let oversized = directory.path().join("oversized.pem");
        let size = usize::try_from(MAX_VERIFICATION_KEY_BYTES + 1).unwrap();
        std::fs::write(&oversized, vec![0; size]).expect("write oversized public key");
        assert!(XciVerificationKey::read_fixed(&oversized).is_err());
        assert!(XciVerificationKey::read_fixed(directory.path()).is_err());
    }

    #[test]
    fn card_header_uses_pkcs1_v1_5_sha256_and_rejects_mutation() {
        let signing_key = &crate::test_synthetic_verification::keys().anchor;
        let verification_key = XciVerificationKey::for_test(&signing_key.to_public_key());
        let mut header = [0_u8; 0x200];
        header[0x100..0x104].copy_from_slice(b"HEAD");
        let digest = Sha256::digest(&header[0x100..]);
        let signature = signing_key
            .sign_with_rng(
                &mut rand::thread_rng(),
                Pkcs1v15Sign::new::<Sha256>(),
                &digest,
            )
            .expect("sign synthetic card header");
        header[..0x100].copy_from_slice(&signature);
        let cancellation = CancellationHandle::new();
        assert!(
            verify_card_signature(
                &mut std::io::Cursor::new(header),
                0x200,
                &verification_key,
                &cancellation,
            )
            .is_ok()
        );

        let mut altered = header;
        altered[0x100] ^= 1;
        assert_eq!(
            verify_card_signature(
                &mut std::io::Cursor::new(altered),
                0x200,
                &verification_key,
                &cancellation,
            ),
            Err(OperationFailureCode::InvalidXciImage)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn profile_parser_stops_when_cancellation_arrives_between_reads() {
        let image = crate::test_synthetic_xci::valid().image;
        let length = image.len() as u64;
        let cancellation = CancellationHandle::new();
        let mut reader = CancelAfterRead {
            inner: Cursor::new(image),
            cancellation: &cancellation,
            max_read: usize::MAX,
        };
        assert_eq!(
            super::validate_profile(&mut reader, length, &cancellation),
            Err(OperationFailureCode::Cancelled)
        );
    }
}
