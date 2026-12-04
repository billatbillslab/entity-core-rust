//! ⛔ **One statement of each IDENTITY side effect** (PLAN-2026-11-18-a steps
//! 4–5). The §6.4 / §7.6 item 4 cascades, the §6.3 phase-2 cap effects and the
//! arrival pass read through `lookup` / `scan_all` / `load` and write through
//! the handler's pipeline's awaited writes, so a consumer that waits is
//! awaited and a failed read is an `Err`, never an absence. (Step 5 (d2)
//! deleted the synchronous road these once also ran on.)

use std::collections::HashMap;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{LocationEntry, StoreError};

use crate::handler::IdentityHandler;
use crate::validation::IdentityCtx;

/// What a sweep could not establish, kept while it goes on with everything it
/// CAN read (§6.7.6 item 3: a revocation sweep whose precondition read failed
/// does not proceed as if complete, and reports the failure). The first
/// error's kind (`500` / `507`) is the report's.
#[derive(Default)]
pub(crate) struct Unfinished {
    first: Option<StoreError>,
    what: Vec<String>,
}

impl Unfinished {
    pub(crate) fn note(&mut self, what: impl Into<String>, e: StoreError) {
        self.what.push(format!("{}: {e}", what.into()));
        self.first.get_or_insert(e);
    }

    /// Fold another sweep's result in.
    pub(crate) fn absorb(&mut self, r: Result<(), StoreError>) {
        if let Err(e) = r {
            self.what.push(e.to_string());
            self.first.get_or_insert(e);
        }
    }

    /// `Ok` when everything was read; otherwise the first error's kind,
    /// naming everything that could not be.
    pub(crate) fn finish(self, sweep: &str) -> Result<(), StoreError> {
        let Some(first) = self.first else {
            return Ok(());
        };
        let message = format!(
            "{sweep} did not complete; not established: {}",
            self.what.join("; ")
        );
        Err(match first {
            StoreError::Full(_) => StoreError::Full(message),
            StoreError::Internal(_) => StoreError::Internal(message),
        })
    }
}

impl IdentityHandler {
    /// ⭐ **Run a verdict — `compute`, over an [`IdentityCtx`]** (PLAN-2026-11-18-a
    /// step 5 (d1)): its reads are read ahead (`entity_store::read_ahead`), and
    /// ⛔ **a read that failed is `Err`** — `500 storage_error` / `507` to the
    /// caller, never a statement that does not verify, no anchor or no entry.
    /// `compute` runs once per pass, so it must be free of side effects: a
    /// side effect runs after, over what it returned.
    pub(crate) async fn judged<R>(
        &self,
        included: &HashMap<Hash, Entity>,
        compute: impl Fn(&IdentityCtx<'_>) -> R,
    ) -> Result<R, StoreError> {
        entity_store::read_ahead(
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &HashMap::new(),
            |ra| compute(&self.ctx(ra, included)),
        )
        .await
    }

    /// The hash bound at `path`.
    pub(crate) async fn binding_on(&self, path: &str) -> Result<Option<Hash>, StoreError> {
        self.location_index.lookup(path).await
    }

    /// Every binding under `prefix`.
    pub(crate) async fn listing_on(&self, prefix: &str) -> Result<Vec<LocationEntry>, StoreError> {
        entity_store::scan_all(self.location_index.as_ref(), prefix).await
    }

    /// The body of `hash`.
    pub(crate) async fn body_on(&self, hash: &Hash) -> Result<Option<Entity>, StoreError> {
        self.content_store.load(hash).await
    }

    /// Bind `path → hash`; a bind that did not commit is an `Err`.
    pub(crate) async fn bind_on(&self, path: &str, hash: Hash) -> Result<(), StoreError> {
        let cascade = self
            .pipeline
            .set_async(path, hash, entity_store::EmitContext::default())
            .await;
        entity_handler::refused_as_store_error(&cascade, path)
    }

    /// Unbind `path`; a removal that did not commit is an `Err`.
    pub(crate) async fn unbind_on(&self, path: &str) -> Result<(), StoreError> {
        let (_, cascade) = self
            .pipeline
            .remove_async(path, entity_store::EmitContext::default())
            .await;
        entity_handler::refused_as_store_error(&cascade, path)
    }
}
