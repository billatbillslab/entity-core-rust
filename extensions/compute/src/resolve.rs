use std::collections::{HashMap, HashSet};

use crate::types::{is_compute_type, ComputeError, ComputeValue};
use entity_entity::Entity;
use entity_hash::Hash;

/// Three-tier entity resolution per §4.2, with expression-graph scoping (v3.6 D2),
/// sealed set authorization (v3.7 D5) and ⛔ **A-67 Amendment 3 §15.4: being a
/// compute type admits nothing by itself** (core `-L`).
///
/// 1. *Supplied*: the request's `included`, under the hash the peer COMPUTES
///    (an entry keyed by H whose entity is something else supplies nothing).
/// 2. The encountered set: what this evaluation created, or reached through an
///    admitted read (a `lookup/tree` its authority covered, a scope it
///    captured).
/// 3. Held: the local store, through `stored` (the evaluator passes its one
///    body read, `EvalContext::read_body`) — **only** for a hash that is in
///    the sealed set or that `held_admitted` admits (the peer's own act, or
///    bound at a path the evaluation's principal may `get`). A hash neither
///    admits is never read, and answers exactly as one not held (L2).
///
/// Post-resolution: `validate_compute_resolvable` — Tier 1/2 checks.
pub fn resolve(
    hash: &Hash,
    included: &HashMap<Hash, Entity>,
    encountered: &HashMap<Hash, Entity>,
    stored: &dyn Fn(&Hash) -> Option<Entity>,
    authorized_data_hashes: &HashSet<Hash>,
    held_admitted: &dyn Fn(&Hash) -> bool,
) -> Option<Entity> {
    if let Some(entity) = included
        .get(hash)
        .filter(|e| e.content_hash == *hash && e.validate().is_ok())
    {
        return validate_compute_resolvable(entity.clone(), hash, authorized_data_hashes);
    }

    if let Some(entity) = encountered.get(hash) {
        return validate_compute_resolvable(entity.clone(), hash, authorized_data_hashes);
    }

    // ⛔ Decided before the store is read: held admits nothing (§15.4).
    if !authorized_data_hashes.contains(hash) && !held_admitted(hash) {
        return None;
    }
    let entity = stored(hash)?;
    validate_compute_resolvable(entity, hash, authorized_data_hashes)
}

/// Validate that a reached entity is authorized for compute access (§4.2 D2/D5).
///
/// Tier 1: a compute type — **reached by one of [`resolve`]'s admitting roads**
///         (supplied, created or read by this evaluation, the peer's own act,
///         or bound readable). It was *"always allowed"* for any held
///         compute-typed entity, which made Tier 1 a by-hash read of every
///         `compute/literal` and `compute/result` this peer holds (A-67 §15.4).
/// Tier 2: sealed set from installed subgraph (authorized_data_hashes) — non-compute
///         entities authorized at install time via path-hint validation.
fn validate_compute_resolvable(
    entity: Entity,
    hash: &Hash,
    authorized_data_hashes: &HashSet<Hash>,
) -> Option<Entity> {
    // Tier 2: sealed set — installed subgraph authorized data
    if authorized_data_hashes.contains(hash) {
        return Some(entity);
    }
    // Tier 1: compute type, reached by an admitting road (the caller's)
    if is_compute_type(&entity) {
        return Some(entity);
    }
    None
}

/// Resolve or return a not_found error (§4.1 V31 helper).
pub fn resolve_or_error(
    hash: &Hash,
    included: &HashMap<Hash, Entity>,
    encountered: &HashMap<Hash, Entity>,
    stored: &dyn Fn(&Hash) -> Option<Entity>,
    authorized_data_hashes: &HashSet<Hash>,
    held_admitted: &dyn Fn(&Hash) -> bool,
    label: &str,
) -> Result<Entity, ComputeValue> {
    match resolve(
        hash,
        included,
        encountered,
        stored,
        authorized_data_hashes,
        held_admitted,
    ) {
        Some(entity) => Ok(entity),
        None => Err(
            ComputeError::NotFound(format!("Cannot resolve hash for {}: {}", label, hash))
                .to_value(),
        ),
    }
}
