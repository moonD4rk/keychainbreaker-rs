//! Unlocking: the master key, the database key and the per-record keys.

use crate::crypto::{
    IV_LEN, KEY_LEN, Key, decrypt_cbc, derive_master_key, mix_entropy, unwrap_key,
};
use crate::error::{Error, Reason, Result};
use crate::keychain::Keychain;
use crate::parse::{
    Record, SSGP_LABEL_LEN, TABLE_SYMMETRIC_KEY, parse_key_blob_header, parse_record,
};
use crate::records::{RecordKeys, Secrets};

/// The length of a keychain master key, a three-key 3DES key.
pub const MASTER_KEY_LEN: usize = KEY_LEN;

impl Keychain {
    /// Unlocks the keychain with its password, from which PBKDF2-HMAC-SHA1 derives the master
    /// key.
    ///
    /// macOS 26.4 and later also protect the login keychain with an entropy file of its own, so
    /// the password alone no longer derives the master key and this returns
    /// [`Error::WrongKey`]: use [`Keychain::unlock_with_entropy`] for such a keychain.
    ///
    /// # Errors
    ///
    /// [`Error::WrongKey`] for a wrong password. A failed attempt leaves the keychain as it was,
    /// so another credential can be tried.
    pub fn unlock_with_password(&mut self, password: impl AsRef<[u8]>) -> Result<()> {
        let master_key = derive_master_key(password.as_ref(), &self.db_blob.salt);
        self.unlock(&master_key)
    }

    /// Unlocks a login keychain that macOS 26.4 and later protect with an entropy file in
    /// addition to the password: the master key derives from `HMAC-SHA256(entropy, password)`
    /// rather than the password alone.
    ///
    /// `entropy` is the raw secret stored at [`Keychain::entropy_path`];
    /// [`decode_entropy`](crate::decode_entropy) reads it from that file's contents.
    ///
    /// # Errors
    ///
    /// [`Error::WrongKey`] for a wrong password or entropy, [`Error::InvalidEntropy`] for empty
    /// entropy. A failed attempt leaves the keychain as it was.
    pub fn unlock_with_entropy(
        &mut self,
        password: impl AsRef<[u8]>,
        entropy: &[u8],
    ) -> Result<()> {
        if entropy.is_empty() {
            return Err(Error::InvalidEntropy("entropy is empty".into()));
        }
        let passphrase = mix_entropy(entropy, password.as_ref())?;
        let master_key = derive_master_key(&passphrase, &self.db_blob.salt);
        self.unlock(&master_key)
    }

    /// Unlocks the keychain with its master key, which needs neither the password nor an entropy
    /// file.
    ///
    /// ```
    /// use keychainbreaker::Keychain;
    ///
    /// let mut kc = Keychain::open("tests/data/test.keychain-db")?;
    /// let mut key = [0; keychainbreaker::MASTER_KEY_LEN];
    /// hex::decode_to_slice("4557eb716bbf20200945109cf3b884af9aca72e890e47c07", &mut key)
    ///     .expect("valid hex");
    /// kc.unlock_with_key(&key)?;
    /// assert!(kc.is_unlocked());
    /// # Ok::<(), keychainbreaker::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::WrongKey`] for a wrong key. A failed attempt leaves the keychain as it was, so
    /// another key can be tried.
    pub fn unlock_with_key(&mut self, key: &[u8; MASTER_KEY_LEN]) -> Result<()> {
        self.unlock(key)
    }

    /// Whether an unlock has succeeded.
    pub const fn is_unlocked(&self) -> bool {
        self.secrets.is_some()
    }

    fn unlock(&mut self, master_key: &Key) -> Result<()> {
        let encrypted = self.encrypted_db_key()?;
        let plain =
            decrypt_cbc(master_key, &self.db_blob.iv, encrypted).map_err(|_| Error::WrongKey)?;
        let db_key: Key = *plain.first_chunk().ok_or(Error::WrongKey)?;
        let record_keys = self.recover_record_keys(&db_key)?;
        self.logger
            .debug("unlocked", &[("record_keys", &record_keys.len())]);
        self.secrets = Some(Secrets {
            db_key,
            record_keys,
        });
        Ok(())
    }

    /// Unwraps the per-record keys in the SymmetricKey table, indexed by the SSGP label they
    /// serve.
    fn recover_record_keys(&self, db_key: &Key) -> Result<RecordKeys> {
        let (table, schema) = self
            .tables
            .get(&TABLE_SYMMETRIC_KEY)
            .and_then(|table| Some((table, table.schema.as_ref()?)))
            .ok_or_else(|| Reason::from("no SymmetricKey table"))?;
        let keys: RecordKeys = table
            .record_offsets
            .iter()
            .filter_map(|&off| {
                let offset = table.offset.saturating_add(off as usize);
                let rec = parse_record(&self.buf, offset, schema).ok()?;
                let wrapped = parse_wrapped_key(&rec).ok()?;
                let key = unwrap_key(wrapped.ciphertext, &wrapped.iv, db_key).ok()?;
                Some((*wrapped.label, key))
            })
            .collect();
        self.logger.debug(
            "recovered record keys",
            &[
                ("keys", &keys.len()),
                ("records", &table.record_offsets.len()),
            ],
        );
        if keys.is_empty() {
            return Err(Error::WrongKey);
        }
        Ok(keys)
    }
}

/// A record key as the SymmetricKey table stores it.
struct WrappedKey<'a> {
    /// The SSGP label of the records the key decrypts.
    label: &'a [u8; SSGP_LABEL_LEN],
    ciphertext: &'a [u8],
    iv: [u8; IV_LEN],
}

fn parse_wrapped_key<'a>(rec: &Record<'a>) -> Result<WrappedKey<'a>, Reason> {
    let header = parse_key_blob_header(rec.payload)?;
    let label = header
        .ssgp_label(rec.payload)
        .ok_or("key is not filed under an SSGP label")?;
    Ok(WrappedKey {
        label,
        ciphertext: header.ciphertext(rec.payload)?,
        iv: header.iv,
    })
}
