//! Schema-cached label sorting for [`super::SeriesBatch`].

use super::{
    LabelRef,
    SeriesBatch,
    StringArena,
};
use crate::hash::{
    LabelSetHasher,
    SymHashCache,
};

/// Maximum label count per series handled by the stack-resident 2-slot
/// schema permutation cache in [`SortScratch`].
pub(super) const SORT_FAST_MAX_LABELS: usize = 24;

#[derive(Debug, Clone, Copy)]
pub(super) struct SortSchema {
    pub(super) len: u8,
    pub(super) is_identity: bool,
    pub(super) names: [u32; SORT_FAST_MAX_LABELS],
    pub(super) perm: [u8; SORT_FAST_MAX_LABELS],
    /// Identity hasher already fed the schema's sorted names, or `None`
    /// until [`SortScratch::push_sorted_hashed`] first needs it.
    names_hasher: Option<LabelSetHasher>,
}

impl Default for SortSchema {
    fn default() -> Self {
        Self {
            len: 0,
            is_identity: true,
            names: [0; SORT_FAST_MAX_LABELS],
            perm: [0; SORT_FAST_MAX_LABELS],
            names_hasher: None,
        }
    }
}

/// Reusable scratch state for label sorting across a [`SeriesBatch`].
///
/// Caches the sorted permutation of the last two distinct unsorted label-name
/// schemas (so histogram `_bucket` and `_sum`/`_count` series do not evict
/// each other). Consecutive series sharing a schema skip all string/rank
/// comparisons and apply the cached permutation directly via a stack gather.
#[derive(Debug, Default)]
pub struct SortScratch {
    pub(super) schemas: [SortSchema; 2],
    next_slot: usize,
}

impl SortScratch {
    /// Reset cached schemas before sorting a new batch (symbol IDs are
    /// batch-local).
    #[inline]
    pub fn reset(&mut self) {
        self.schemas[0].len = 0;
        self.schemas[1].len = 0;
        self.next_slot = 0;
    }

    /// Append `src` into `dst` sorted by label name against `arena`, reusing a
    /// cached permutation whenever `src`'s unsorted label-name sequence matches
    /// one of the last two seen schemas.
    #[inline]
    pub fn push_sorted(&mut self, arena: &StringArena, src: &[LabelRef], dst: &mut Vec<LabelRef>) {
        let len = src.len();
        if len <= 1 {
            dst.extend_from_slice(src);
            return;
        }
        if len <= SORT_FAST_MAX_LABELS {
            let slot = self.find_or_compute_schema(arena, src);
            let schema = &self.schemas[slot];
            if schema.is_identity {
                dst.extend_from_slice(src);
            } else {
                dst.extend(schema.perm[..len].iter().map(|&idx| src[idx as usize]));
            }
        } else {
            let start = dst.len();
            dst.extend_from_slice(src);
            SeriesBatch::sort_label_refs(arena, &mut dst[start..]);
        }
    }

    /// [`Self::push_sorted`], also returning the series identity: the
    /// [`LabelSetHasher`] hash of the sorted labels. The name half of the
    /// hash depends only on the schema, so it is cached with the permutation.
    #[inline]
    pub(crate) fn push_sorted_hashed(
        &mut self,
        arena: &StringArena,
        sym_cache: &mut SymHashCache,
        src: &[LabelRef],
        dst: &mut Vec<LabelRef>,
    ) -> u64 {
        let len = src.len();
        if len <= 1 || len > SORT_FAST_MAX_LABELS {
            let start = dst.len();
            self.push_sorted(arena, src, dst);
            let mut hasher = LabelSetHasher::default();
            for label in &dst[start..] {
                hasher.write_label(
                    sym_cache.sym_hash(arena, label.name),
                    sym_cache.sym_hash(arena, label.value),
                );
            }
            return hasher.finish();
        }
        let slot = self.find_or_compute_schema(arena, src);
        let schema = &mut self.schemas[slot];
        let perm = &schema.perm[..len];
        let mut hasher = *schema.names_hasher.get_or_insert_with(|| {
            let mut hasher = LabelSetHasher::default();
            for &idx in perm {
                hasher.write_name(sym_cache.sym_hash(arena, src[idx as usize].name));
            }
            hasher
        });
        let start = dst.len();
        dst.extend_from_slice(src);
        let sorted = &mut dst[start..];
        if schema.is_identity {
            for label in sorted {
                hasher.write_value(sym_cache.sym_hash(arena, label.value));
            }
        } else {
            for (out, &idx) in sorted.iter_mut().zip(perm) {
                let label = src[idx as usize];
                hasher.write_value(sym_cache.sym_hash(arena, label.value));
                *out = label;
            }
        }
        hasher.finish()
    }

    #[inline]
    pub(super) fn find_or_compute_schema(
        &mut self,
        arena: &StringArena,
        slice: &[LabelRef],
    ) -> usize {
        let len = slice.len();
        if self.schemas[0].len as usize == len
            && schema_names_match(&self.schemas[0].names[..len], slice)
        {
            return 0;
        }
        if self.schemas[1].len as usize == len
            && schema_names_match(&self.schemas[1].names[..len], slice)
        {
            return 1;
        }
        self.insert_schema(arena, slice)
    }

    #[cold]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "len <= SORT_FAST_MAX_LABELS (24) fits in u8"
    )]
    fn insert_schema(&mut self, arena: &StringArena, slice: &[LabelRef]) -> usize {
        let len = slice.len();
        let slot = self.next_slot;
        self.next_slot ^= 1;
        let schema = &mut self.schemas[slot];
        schema.len = len as u8;
        schema.names_hasher = None;
        for (i, label) in slice.iter().enumerate() {
            schema.names[i] = label.name;
            schema.perm[i] = i as u8;
        }
        let mut moved = false;
        for i in 1..len {
            let key_idx = schema.perm[i];
            let key_bytes = arena.get_bytes(slice[key_idx as usize].name);
            if key_bytes >= arena.get_bytes(slice[schema.perm[i - 1] as usize].name) {
                continue;
            }
            moved = true;
            let mut j = i;
            while j > 0 && arena.get_bytes(slice[schema.perm[j - 1] as usize].name) > key_bytes {
                schema.perm[j] = schema.perm[j - 1];
                j -= 1;
            }
            schema.perm[j] = key_idx;
        }
        schema.is_identity = !moved;
        slot
    }
}

#[inline]
fn schema_names_match(cached: &[u32], slice: &[LabelRef]) -> bool {
    cached
        .iter()
        .zip(slice)
        .all(|(&name, label)| name == label.name)
}
