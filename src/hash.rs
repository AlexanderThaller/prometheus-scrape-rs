//! Process-internal hashing.
//!
//! An FxHash-style word-at-a-time hasher used where hashes never leave the
//! process: string interning, Kubernetes target indexing, and series/target
//! identities. Hash-flooding resistance is irrelevant for data the agent
//! scraped itself, and values may change between binary versions — nothing
//! persists them.

const SEED: u64 = 0x51_7c_c1_b7_27_22_0a_95;
const SEED2: u64 = 0x9e_37_79_b9_7f_4a_7c_15;

/// Pack a slice of fewer than 8 bytes into a single `u64` word.
#[inline]
fn pack_short_word(bytes: &[u8]) -> u64 {
    let len = bytes.len();
    if len >= 4 {
        let lo = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let hi = u32::from_le_bytes([
            bytes[len - 4],
            bytes[len - 3],
            bytes[len - 2],
            bytes[len - 1],
        ]);
        u64::from(lo) | (u64::from(hi) << 32)
    } else if len > 0 {
        u64::from(bytes[0]) | (u64::from(bytes[len >> 1]) << 8) | (u64::from(bytes[len - 1]) << 16)
    } else {
        0
    }
}

/// `a == b`, inlined for the 4..=16 byte strings most label names and values
/// are, where the `memcmp` call costs more than the comparison itself.
#[inline]
pub(crate) fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if a.len() <= 16 {
        // Two overlapping words cover every byte.
        if let (Some(a0), Some(a1), Some(b0), Some(b1)) = (
            a.first_chunk::<8>(),
            a.last_chunk::<8>(),
            b.first_chunk::<8>(),
            b.last_chunk::<8>(),
        ) {
            return (u64::from_le_bytes(*a0) ^ u64::from_le_bytes(*b0))
                | (u64::from_le_bytes(*a1) ^ u64::from_le_bytes(*b1))
                == 0;
        }
        // Below 8 bytes the packed word holds every byte, except that 4 or
        // more need `len` too, which is equal here.
        return pack_short_word(a) == pack_short_word(b);
    }
    a == b
}

/// Fast single-slice hash: two-lane unrolled for longer inputs (breaks the
/// serial multiply latency chain on exposition lines) and branch-light for
/// short label names/values, with final avalanche mixing so both low bits
/// (table index) and high bits (probe tags) are well-distributed.
#[inline]
pub(crate) fn hash_bytes(bytes: &[u8]) -> u64 {
    let len = bytes.len();
    let hash = if len <= 8 {
        let word = if let Ok(arr) = <[u8; 8]>::try_from(bytes) {
            u64::from_le_bytes(arr)
        } else {
            pack_short_word(bytes)
        };
        // Mix `SEED` in so `hash_bytes(b"")` is non-zero (avoids colliding with
        // the `0` "uncomputed" sentinel in `SymHashCache`).
        (((len as u64).wrapping_mul(SEED2) ^ SEED) ^ word).wrapping_mul(SEED)
    } else {
        let mut h1 = (len as u64).wrapping_mul(SEED);
        let mut h2 = SEED2;
        let (pairs, rem) = bytes.as_chunks::<16>();
        for chunk in pairs {
            let (first, second) = chunk.split_at(8);
            let w1 = u64::from_le_bytes(first.try_into().expect("8-byte half"));
            let w2 = u64::from_le_bytes(second.try_into().expect("8-byte half"));
            h1 = (h1.rotate_left(5) ^ w1).wrapping_mul(SEED);
            h2 = (h2.rotate_left(5) ^ w2).wrapping_mul(SEED);
        }
        let rem_len = rem.len();
        if rem_len >= 8 {
            let w1 = u64::from_le_bytes(rem[..8].try_into().expect("8-byte head"));
            let w2 = u64::from_le_bytes(rem[rem_len - 8..].try_into().expect("8-byte tail"));
            h1 = (h1.rotate_left(5) ^ w1).wrapping_mul(SEED);
            h2 = (h2.rotate_left(5) ^ w2).wrapping_mul(SEED);
        } else if rem_len > 0 {
            let word = pack_short_word(rem);
            h1 = (h1.rotate_left(5) ^ word).wrapping_mul(SEED);
        }
        (h1.rotate_left(5) ^ h2).wrapping_mul(SEED)
    };
    hash ^ (hash >> 33)
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct FxHasher {
    hash: u64,
}

impl FxHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(SEED);
    }
}

impl std::hash::Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        // `hash_bytes` already encodes `bytes.len()`, so one mix preserves
        // slice boundaries and matches `SymHashCache::write_sym`.
        self.add(hash_bytes(bytes));
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
}

/// Series identity over a sorted label set, fed the per-symbol
/// [`hash_bytes`] values of each label's name and value.
///
/// Names and values run in two independent `FxHash` lanes, so each label
/// costs one multiply of latency instead of a serial four-multiply chain
/// (byte hashes already encode their length, so no length words are mixed
/// in). Order-sensitive within each lane; the lanes start non-zero so a
/// zero byte hash still advances them; a final avalanche joins them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LabelSetHasher {
    names: u64,
    values: u64,
}

impl Default for LabelSetHasher {
    fn default() -> Self {
        Self {
            names: SEED2,
            values: SEED,
        }
    }
}

impl LabelSetHasher {
    #[inline]
    pub(crate) fn write_label(&mut self, name_hash: u64, value_hash: u64) {
        self.write_name(name_hash);
        self.write_value(value_hash);
    }

    /// Advance only the name lane. The lanes are independent, so a hasher fed
    /// one label schema's names can be reused for every series with it.
    #[inline]
    pub(crate) fn write_name(&mut self, name_hash: u64) {
        self.names = (self.names.rotate_left(5) ^ name_hash).wrapping_mul(SEED);
    }

    /// Advance only the value lane.
    #[inline]
    pub(crate) fn write_value(&mut self, value_hash: u64) {
        self.values = (self.values.rotate_left(5) ^ value_hash).wrapping_mul(SEED2);
    }

    #[inline]
    pub(crate) fn finish(self) -> u64 {
        let mut x = self.names ^ self.values.rotate_left(32);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }
}

/// Per-scrape cache of `hash_bytes(arena.get_bytes(sym))` indexed by `sym`,
/// avoiding repeated `hash_bytes` calls on recurring label names/values when
/// computing series identity hashes.
///
/// `0` denotes not yet computed (a rare real hash of `0` is simply recomputed;
/// `hash_bytes(b"")` is non-zero so symbol `0` caches cleanly).
#[derive(Debug, Default)]
pub(crate) struct SymHashCache {
    hashes: Vec<u64>,
}

impl SymHashCache {
    pub(crate) fn clear(&mut self) {
        self.hashes.clear();
    }

    #[inline]
    pub(crate) fn write_sym(
        &mut self,
        arena: &crate::batch::StringArena,
        sym: u32,
        hasher: &mut FxHasher,
    ) {
        let h = self.sym_hash(arena, sym);
        hasher.add(h);
    }

    /// Cached `hash_bytes(arena.get_bytes(sym))` (which already encodes the
    /// length).
    #[inline]
    pub(crate) fn sym_hash(&mut self, arena: &crate::batch::StringArena, sym: u32) -> u64 {
        let idx = sym as usize;
        if let Some(&h) = self.hashes.get(idx)
            && h != 0
        {
            return h;
        }
        self.sym_hash_miss(arena, sym, idx)
    }

    #[cold]
    fn sym_hash_miss(&mut self, arena: &crate::batch::StringArena, sym: u32, idx: usize) -> u64 {
        if idx >= self.hashes.len() {
            self.hashes.resize(arena.len().max(idx + 1), 0);
        }
        let h = hash_bytes(arena.get_bytes(sym));
        self.hashes[idx] = h;
        h
    }
}

#[cfg(test)]
mod tests {
    use std::hash::Hasher as _;

    use super::{
        FxHasher,
        LabelSetHasher,
        bytes_eq,
        hash_bytes,
    };

    fn hash(parts: &[&[u8]]) -> u64 {
        let mut hasher = FxHasher::default();
        for part in parts {
            hasher.write(part);
        }
        hasher.finish()
    }

    fn label_set(labels: &[(&str, &str)]) -> u64 {
        let mut hasher = LabelSetHasher::default();
        for (name, value) in labels {
            hasher.write_label(hash_bytes(name.as_bytes()), hash_bytes(value.as_bytes()));
        }
        hasher.finish()
    }

    #[test]
    fn label_set_identity_distinguishes_pairing_order_and_count() {
        let base = label_set(&[("a", "1"), ("b", "2")]);
        assert_eq!(base, label_set(&[("a", "1"), ("b", "2")]));
        // Values swapped between names.
        assert_ne!(base, label_set(&[("a", "2"), ("b", "1")]));
        // Name and value swapped.
        assert_ne!(label_set(&[("a", "b")]), label_set(&[("b", "a")]));
        // Extra or empty-boundary labels.
        assert_ne!(base, label_set(&[("a", "1")]));
        assert_ne!(base, label_set(&[("a", "1"), ("b", "2"), ("c", "")]));
        assert_ne!(label_set(&[]), label_set(&[("", "")]));
        assert_ne!(label_set(&[("ab", "c")]), label_set(&[("a", "bc")]));
    }

    #[test]
    fn bytes_eq_matches_slice_equality() {
        for len in 0usize..=40 {
            let a: Vec<u8> = (b'a'..).take(len).collect();
            assert!(bytes_eq(&a, &a.clone()), "len={len}");
            for i in 0..len {
                for bit in 0..8 {
                    let mut b = a.clone();
                    b[i] ^= 1 << bit;
                    assert!(!bytes_eq(&a, &b), "len={len} byte={i} bit={bit}");
                }
            }
            let mut longer = a.clone();
            longer.push(0);
            assert!(!bytes_eq(&a, &longer), "len={len} longer");
            assert!(!bytes_eq(&longer, &a), "len={len} shorter");
        }
    }

    #[test]
    fn distinguishes_boundaries_and_padding() {
        // Zero-padded tails must not collide with explicit zero bytes.
        assert_ne!(hash(&[b"a"]), hash(&[b"a\0"]));
        assert_ne!(hash(&[b"a"]), hash(&[b"a\0\0\0\0\0\0\0"]));
        // Same bytes, different chunk alignment.
        assert_ne!(hash(&[b"abcdefgh", b"i"]), hash(&[b"abcdefghi"]));
        // Deterministic.
        assert_eq!(hash(&[b"abcdefghi"]), hash(&[b"abcdefghi"]));
        assert_ne!(hash(&[b""]), hash(&[b"x"]));

        // Single-slice hash_bytes covers all length classes cleanly.
        assert_ne!(hash_bytes(b""), hash_bytes(b"\0"));
        assert_ne!(hash_bytes(b"a"), hash_bytes(b"a\0"));
        assert_ne!(hash_bytes(b"abc"), hash_bytes(b"abd"));
        assert_ne!(hash_bytes(b"abcd"), hash_bytes(b"abce"));
        assert_ne!(hash_bytes(b"abcdefg"), hash_bytes(b"abcdefh"));
        assert_ne!(hash_bytes(b"abcdefgh"), hash_bytes(b"abcdefgi"));
        assert_ne!(
            hash_bytes(b"0123456789abcdef0"),
            hash_bytes(b"0123456789abcdef1")
        );
        assert_eq!(
            hash_bytes(b"0123456789abcdef0123456789"),
            hash_bytes(b"0123456789abcdef0123456789")
        );
        // Exercise two-lane (>=16 byte) paths and every remainder length.
        for len in 1usize..=80 {
            let mut a = vec![b'x'; len];
            let mut b = a.clone();
            b[len - 1] = b'y';
            assert_ne!(hash_bytes(&a), hash_bytes(&b), "len={len} tail");
            a[0] = b'z';
            assert_ne!(hash_bytes(&a), hash_bytes(&b), "len={len} head");
        }
    }
}
