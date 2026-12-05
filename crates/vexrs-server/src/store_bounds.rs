//! Bounded capacity and eviction helpers for in-memory server stores.

use std::collections::HashMap;
use std::hash::Hash;

pub const DEFAULT_MAX_ENTRIES: usize = 10_000;

/// Ensures `map` has room for at least one new entry (`len < max_entries`) by
/// first pruning expired entries (`!is_live(v)`), and then evicting the lowest
/// `(priority, seq)` entry until capacity allows insertion.
pub(crate) fn evict_to_fit<K, V, FKeep, FPrio>(
    map: &mut HashMap<K, V>,
    max_entries: usize,
    mut is_live: FKeep,
    mut eviction_key: FPrio,
) where
    K: Eq + Hash + Clone,
    FKeep: FnMut(&V) -> bool,
    FPrio: FnMut(&V) -> (u8, u64),
{
    let cap = max_entries.max(1);
    if map.len() < cap {
        return;
    }
    map.retain(|_, v| is_live(v));
    while map.len() >= cap {
        let Some(victim) = map
            .iter()
            .min_by_key(|(_, v)| eviction_key(v))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&victim);
    }
}
