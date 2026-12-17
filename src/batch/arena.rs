//! Contiguous UTF-8 [`StringArena`] and reusable [`StringInterner`].

use std::sync::atomic::{
    AtomicU64,
    Ordering,
};

use crate::wire::{
    ProbeTable,
    to_u32,
};

static NEXT_ARENA_ID: AtomicU64 = AtomicU64::new(1);

fn next_arena_id() -> u64 {
    NEXT_ARENA_ID.fetch_add(1, Ordering::Relaxed)
}

/// Contiguous UTF-8 string arena indexed by `u32` symbol IDs.
///
/// Symbol `0` is always the empty string `""` (matching remote-write 2.0).
/// Stores dense 4-byte start `offsets` (plus one trailing sentinel equal to
/// `bytes.len()`) so symbol `i` occupies `offsets[i]..offsets[i + 1]` — half
/// the index footprint of `(offset, len)` pairs.
#[derive(Debug)]
pub struct StringArena {
    id: u64,
    bytes: String,
    offsets: Vec<u32>,
}

impl Clone for StringArena {
    fn clone(&self) -> Self {
        Self {
            id: next_arena_id(),
            bytes: self.bytes.clone(),
            offsets: self.offsets.clone(),
        }
    }
}

impl PartialEq for StringArena {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes && self.offsets == other.offsets
    }
}

impl Eq for StringArena {}

impl Default for StringArena {
    fn default() -> Self {
        Self {
            id: next_arena_id(),
            bytes: String::new(),
            offsets: vec![0, 0],
        }
    }
}

impl StringArena {
    /// Pre-size the arena for an expected number of unique strings and bytes.
    #[must_use]
    pub fn with_capacity(bytes_cap: usize, spans_cap: usize) -> Self {
        let mut offsets = Vec::with_capacity(spans_cap.max(1) + 1);
        offsets.push(0);
        offsets.push(0);
        Self {
            id: next_arena_id(),
            bytes: String::with_capacity(bytes_cap),
            offsets,
        }
    }

    #[inline]
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Reset to only symbol `0` (`""`), keeping allocated capacity.
    pub fn clear(&mut self) {
        self.id = next_arena_id();
        self.bytes.clear();
        self.offsets.clear();
        self.offsets.push(0);
        self.offsets.push(0);
    }

    /// Number of symbols currently in the arena (including symbol `0` = `""`).
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.offsets.len() - 1
    }

    /// Always `true` when only symbol `0` (`""`) is present.
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.offsets.len() <= 2
    }

    /// Resolve a symbol ID to its raw UTF-8 byte slice without `str`
    /// char-boundary checks.
    #[must_use]
    #[inline]
    pub fn get_bytes(&self, sym: u32) -> &[u8] {
        let idx = sym as usize;
        let start = self.offsets[idx] as usize;
        let end = self.offsets[idx + 1] as usize;
        &self.bytes.as_bytes()[start..end]
    }

    /// Resolve a symbol ID to its UTF-8 string slice.
    #[must_use]
    #[inline]
    pub fn get(&self, sym: u32) -> &str {
        let idx = sym as usize;
        let start = self.offsets[idx] as usize;
        let end = self.offsets[idx + 1] as usize;
        &self.bytes[start..end]
    }

    /// Linearly search the arena for `text`, returning its symbol ID if
    /// present. Used once per batch by read-only relabel preparation when no
    /// [`StringInterner`] is attached to the arena.
    #[must_use]
    pub fn find(&self, text: &str) -> Option<u32> {
        if text.is_empty() {
            return Some(0);
        }
        let needle = text.as_bytes();
        let needle_len = u32::try_from(needle.len()).ok()?;
        let raw = self.bytes.as_bytes();
        for (idx, pair) in self.offsets.windows(2).enumerate().skip(1) {
            let start = pair[0];
            let end = pair[1];
            if end - start == needle_len && &raw[start as usize..end as usize] == needle {
                return u32::try_from(idx).ok();
            }
        }
        None
    }

    /// Append a new non-empty string unconditionally and return its symbol ID.
    /// Callers must ensure `text` is not already present (via
    /// [`StringInterner`]).
    #[inline]
    fn push_raw(&mut self, text: &str) -> u32 {
        let sym = to_u32(self.offsets.len() - 1);
        self.bytes.push_str(text);
        let end = to_u32(self.bytes.len());
        self.offsets.push(end);
        sym
    }
}

/// Reusable open-addressed interner operating against a [`StringArena`].
///
/// Stored on long-lived scrape/sender tasks — never inside a queued
/// [`super::SeriesBatch`] — so steady-state scrapes allocate no hash table and
/// queued batches carry zero table overhead.
#[derive(Debug, Default)]
pub struct StringInterner {
    table: ProbeTable,
    arena_id: u64,
}

impl StringInterner {
    /// Clear all entries in O(1) via a generation bump (zeroing only on
    /// 16-bit wraparound).
    pub fn clear(&mut self) {
        self.arena_id = 0;
        self.table.clear();
    }

    /// Ensure every symbol already present in `arena` (and no stale symbols
    /// from another or cleared arena) is indexed in this interner. In the
    /// steady-state synced path this is two integer comparisons.
    #[inline]
    pub fn sync_with(&mut self, arena: &StringArena) {
        let arena_syms = arena.len().saturating_sub(1);
        if self.arena_id != arena.id || self.table.len() != arena_syms {
            if arena_syms == 0 {
                self.table.clear();
                self.arena_id = arena.id;
            } else {
                self.table
                    .reindex(arena, arena.len(), false, StringArena::get_bytes);
                self.arena_id = arena.id;
            }
        }
    }

    /// Intern `text` into `arena`, returning its `u32` symbol ID (`0` for
    /// `""`).
    #[inline]
    pub fn intern(&mut self, arena: &mut StringArena, text: &str) -> u32 {
        if text.is_empty() {
            return 0;
        }
        if self.arena_id == 0 {
            if arena.len() > 1 {
                self.sync_with(arena);
            } else {
                self.arena_id = arena.id;
            }
        }
        debug_assert_eq!(
            self.arena_id, arena.id,
            "StringInterner used against a different StringArena without clear()/sync_with()"
        );
        self.table.intern(
            arena,
            text.as_bytes(),
            StringArena::get_bytes,
            StringArena::len,
            |a| a.push_raw(text),
        )
    }

    /// Look up `text` without inserting it. Returns `Some(0)` for `""`.
    #[must_use]
    #[inline]
    pub fn lookup(&self, arena: &StringArena, text: &str) -> Option<u32> {
        if text.is_empty() {
            return Some(0);
        }
        debug_assert!(
            self.arena_id == 0 || self.arena_id == arena.id,
            "StringInterner::lookup used against a different StringArena without \
             clear()/sync_with()"
        );
        if self.arena_id != arena.id {
            return None;
        }
        self.table
            .lookup(arena, text.as_bytes(), StringArena::get_bytes)
    }

    #[cfg(test)]
    pub(super) fn table_capacity(&self) -> usize {
        self.table.capacity()
    }
}
