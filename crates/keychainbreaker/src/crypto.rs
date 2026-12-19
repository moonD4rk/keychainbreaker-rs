//! 3DES-CBC, Apple's RFC 3217 key unwrapping and the master key derivation.

use cbc::Decryptor;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use des::TdesEde3;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, Reason};

const BLOCK_SIZE: usize = 8;
pub(crate) const IV_LEN: usize = BLOCK_SIZE;
pub(crate) const KEY_LEN: usize = 24;
const PBKDF2_ITERATIONS: u32 = 1000;
/// The fixed IV of Apple's CMS key wrapping (RFC 3217).
const CMS_WRAP_IV: [u8; IV_LEN] = [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05];
/// The stage 2 ciphertext of a record key, which stage 1 leaves reversed at the start.
const STAGE_2_CIPHERTEXT_LEN: usize = 32;
/// What precedes the key in the stage 2 plaintext of a record key.
const RECORD_KEY_PREFIX_LEN: usize = 4;

/// A three-key 3DES key: the master key, the database key or a record key.
pub(crate) type Key = [u8; KEY_LEN];

/// Decrypts 3DES-CBC ciphertext and strips its PKCS#7 padding.
pub(crate) fn decrypt_cbc(key: &Key, iv: &[u8; IV_LEN], data: &[u8]) -> Result<Vec<u8>, Reason> {
    if data.is_empty() {
        return Err("ciphertext is empty".into());
    }
    if !data.len().is_multiple_of(BLOCK_SIZE) {
        return Err("ciphertext not aligned to block size".into());
    }
    let mut plain = data.to_vec();
    let decrypted = Decryptor::<TdesEde3>::new(key.into(), iv.into())
        .decrypt_padded::<NoPadding>(&mut plain)
        .map_err(|_| "ciphertext not aligned to block size")?;
    let pad = decrypted.last().map_or(0, |&byte| usize::from(byte));
    if pad == 0 || pad > BLOCK_SIZE {
        return Err(format!("invalid padding value {pad}").into());
    }
    let len = decrypted.len() - pad;
    if decrypted
        .iter()
        .skip(len)
        .any(|&byte| usize::from(byte) != pad)
    {
        return Err("padding verification failed".into());
    }
    plain.truncate(len);
    Ok(plain)
}

/// Unwraps a 24-byte symmetric key (RFC 3217): decrypt with the CMS IV, reverse the first 32
/// bytes, decrypt again with the record's IV.
pub(crate) fn unwrap_key(wrapped: &[u8], iv: &[u8; IV_LEN], db_key: &Key) -> Result<Key, Reason> {
    let plain = decrypt_cbc(db_key, &CMS_WRAP_IV, wrapped)
        .map(Zeroizing::new)
        .map_err(|error| format!("key unwrap stage 1: {error}"))?;
    let mut reversed: Zeroizing<[u8; STAGE_2_CIPHERTEXT_LEN]> = Zeroizing::new(
        *plain
            .first_chunk()
            .ok_or("decrypted blob too short for key unwrap")?,
    );
    reversed.reverse();
    let unwrapped = decrypt_cbc(db_key, iv, reversed.as_slice())
        .map(Zeroizing::new)
        .map_err(|error| format!("key unwrap stage 2: {error}"))?;
    let key = unwrapped
        .get(RECORD_KEY_PREFIX_LEN..)
        .ok_or("unwrapped key too short")?;
    key.try_into().map_err(|_| {
        format!(
            "invalid unwrapped key length: got {}, want {KEY_LEN}",
            key.len()
        )
        .into()
    })
}

/// Unwraps a private key like [`unwrap_key`], except that it reverses every byte, not just the
/// first 32.
pub(crate) fn unwrap_private_key(
    wrapped: &[u8],
    iv: &[u8; IV_LEN],
    db_key: &Key,
) -> Result<Vec<u8>, Reason> {
    let mut plain = decrypt_cbc(db_key, &CMS_WRAP_IV, wrapped)
        .map_err(|error| format!("private key unwrap stage 1: {error}"))?;
    plain.reverse();
    decrypt_cbc(db_key, iv, &plain)
        .map_err(|error| format!("private key unwrap stage 2: {error}").into())
}

/// Derives the master key with PBKDF2-HMAC-SHA1 from a passphrase: the password, or on macOS
/// 26.4 and later the output of [`mix_entropy`].
pub(crate) fn derive_master_key(passphrase: &[u8], salt: &[u8]) -> Zeroizing<Key> {
    let mut key = Zeroizing::new([0; KEY_LEN]);
    pbkdf2::pbkdf2_hmac::<Sha1>(passphrase, salt, PBKDF2_ITERATIONS, key.as_mut_slice());
    key
}

/// Folds the entropy into the password the way macOS 26.4 and later do before PBKDF2: the
/// entropy is the HMAC-SHA256 key and the password is the message, as in an HKDF extract step.
pub(crate) fn mix_entropy(entropy: &[u8], password: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut mac = Hmac::<Sha256>::new_from_slice(entropy)
        .map_err(|_| Error::invalid_entropy("entropy is not a usable HMAC key"))?;
    mac.update(password);
    Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "tests assert on known vectors")]

    use cbc::Encryptor;
    use cbc::cipher::BlockModeEncrypt;
    use cbc::cipher::block_padding::Pkcs7;

    use super::*;

    fn encrypt(key: &Key, iv: &[u8; IV_LEN], plain: &[u8]) -> Vec<u8> {
        Encryptor::<TdesEde3>::new(key.into(), iv.into()).encrypt_padded_vec::<Pkcs7>(plain)
    }

    #[test]
    fn pbkdf2_hmac_sha1_rfc6070() {
        let mut out = [0_u8; 20];
        pbkdf2::pbkdf2_hmac::<Sha1>(b"password", b"salt", 2, &mut out);
        assert_eq!(hex::encode(out), "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");
    }

    #[test]
    fn master_key_of_the_fixture() {
        let salt = hex::decode("fc143c45cce245f3e54fbb39141a894e2870dd85").unwrap();
        assert_eq!(
            hex::encode(derive_master_key(b"keychainbreaker-test", &salt)),
            "4557eb716bbf20200945109cf3b884af9aca72e890e47c07"
        );
    }

    // A known answer computed independently (Python hashlib) for the macOS 26.4 derivation.
    #[test]
    fn entropy_derivation_known_answer() {
        let entropy: [u8; 32] = core::array::from_fn(|index| u8::try_from(index).unwrap());
        let salt: [u8; 20] = core::array::from_fn(|index| u8::try_from(index).unwrap());
        let passphrase = mix_entropy(&entropy, b"keychainbreaker-test").unwrap();
        assert_eq!(
            hex::encode(derive_master_key(passphrase.as_slice(), &salt)),
            "1a2f1bb88ccae9b1e61567cefd567b0c14517c7a6e4cc987"
        );
    }

    #[test]
    fn cbc_round_trip() {
        let key = [0xAB; KEY_LEN];
        let iv = [0x12; IV_LEN];
        let plain = b"keychainbreaker test plaintext";
        assert_eq!(
            decrypt_cbc(&key, &iv, &encrypt(&key, &iv, plain)).unwrap(),
            plain
        );
        assert_eq!(
            decrypt_cbc(&key, &iv, &encrypt(&key, &iv, b"")).unwrap(),
            b""
        );
    }

    #[test]
    fn cbc_rejects_bad_input() {
        let key = [0; KEY_LEN];
        let iv = [0; IV_LEN];
        assert_eq!(
            decrypt_cbc(&key, &iv, &[]).unwrap_err(),
            "ciphertext is empty".into()
        );
        assert_eq!(
            decrypt_cbc(&key, &iv, &[0; 7]).unwrap_err(),
            "ciphertext not aligned to block size".into()
        );

        let mut bad_value = [0xAA; 8];
        bad_value[7] = 9;
        let ciphertext = Encryptor::<TdesEde3>::new((&key).into(), (&iv).into())
            .encrypt_padded_vec::<NoPadding>(&bad_value);
        assert_eq!(
            decrypt_cbc(&key, &iv, &ciphertext).unwrap_err(),
            "invalid padding value 9".into()
        );

        let mut bad_bytes = [0x02; 8];
        bad_bytes[6] = 0x03;
        let ciphertext = Encryptor::<TdesEde3>::new((&key).into(), (&iv).into())
            .encrypt_padded_vec::<NoPadding>(&bad_bytes);
        assert_eq!(
            decrypt_cbc(&key, &iv, &ciphertext).unwrap_err(),
            "padding verification failed".into()
        );
    }

    /// Wraps `key` the way Apple does, so `unwrap_key` must return it.
    fn wrap(db_key: &Key, iv: &[u8; IV_LEN], unwrapped: &[u8]) -> Vec<u8> {
        let mut stage2 = encrypt(db_key, iv, unwrapped);
        stage2.reverse();
        encrypt(db_key, &CMS_WRAP_IV, &stage2)
    }

    #[test]
    fn key_unwrap_round_trip() {
        let db_key = [0xAB; KEY_LEN];
        let iv = [0x12; IV_LEN];
        let mut unwrapped = vec![0xEE; 4];
        unwrapped.extend_from_slice(&[0x55; KEY_LEN]);
        assert_eq!(
            unwrap_key(&wrap(&db_key, &iv, &unwrapped), &iv, &db_key).unwrap(),
            [0x55; KEY_LEN]
        );

        let error = unwrap_key(&wrap(&db_key, &iv, &[0x55; KEY_LEN]), &iv, &db_key).unwrap_err();
        assert_eq!(
            error,
            "invalid unwrapped key length: got 20, want 24".into()
        );
    }

    #[test]
    fn private_key_unwrap_round_trip() {
        let db_key = [0xAB; KEY_LEN];
        let iv = [0x12; IV_LEN];
        let key = b"0123456789ab-pkcs8-data-of-any-length";
        assert_eq!(
            unwrap_private_key(&wrap(&db_key, &iv, key), &iv, &db_key).unwrap(),
            key
        );
    }
}
