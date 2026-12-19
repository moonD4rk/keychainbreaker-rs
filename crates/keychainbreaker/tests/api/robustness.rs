use keychainbreaker::{Keychain, MASTER_KEY_LEN};

use crate::{fixture, master_key};

/// Parses, unlocks and reads a keychain, which must never panic whatever the input.
fn exercise(data: &[u8], key: &[u8; MASTER_KEY_LEN]) {
    let Ok(mut keychain) = Keychain::from_bytes(data) else {
        return;
    };
    let _hash = keychain.password_hash();
    read_all(&keychain);
    if keychain.unlock_with_key(key).is_ok() {
        read_all(&keychain);
    }
}

fn read_all(keychain: &Keychain) {
    let _generic = keychain.generic_passwords();
    let _internet = keychain.internet_passwords();
    let _keys = keychain.private_keys();
    let _certs = keychain.certificates();
}

/// xorshift64, so that a failing mutation reproduces.
struct Rng(u64);

impl Rng {
    const fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }
}

/// Overwrites big-endian words, the encoding of every length, offset and count in the format,
/// with values at the edges of their range.
#[test]
fn mutated_keychains_never_panic() {
    let original = fixture();
    let key = master_key();
    let len = u32::try_from(original.len()).unwrap();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let edges = [0, 1, 0x7FFF_FFFF, u32::MAX, len];

    let header_words = (0..512)
        .step_by(4)
        .flat_map(|pos| edges.map(|value| (pos, value)));
    let sampled_words = (0..1000).map(|_| {
        let pos = rng.below(original.len() / 4) * 4;
        let value = match rng.below(3) {
            0 => edges[rng.below(edges.len())],
            _ => u32::try_from(rng.next() >> 32).unwrap(),
        };
        (pos, value)
    });

    let mut buf = original.clone();
    for (pos, value) in header_words.chain(sampled_words).collect::<Vec<_>>() {
        buf[pos..pos + 4].copy_from_slice(&value.to_be_bytes());
        exercise(&buf, &key);
        buf[pos..pos + 4].copy_from_slice(&original[pos..pos + 4]);
    }
}

#[test]
fn truncated_keychains_never_panic() {
    let original = fixture();
    let key = master_key();
    for len in (0..original.len()).step_by(61) {
        exercise(&original[..len], &key);
    }
}
