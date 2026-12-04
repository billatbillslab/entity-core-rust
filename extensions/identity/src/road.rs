//! ⛔ **One statement of each IDENTITY side effect, on both write roads**
//! (PLAN-2026-11-18-a step 4, rule 2). The §6.4 / §7.6 item 4 cascades, the
//! §6.3 phase-2 cap effects and the arrival pass run on the AWAITED road (a
//! handler, an awaited write's consumer) and, until step 5 deletes it, on the
//! SYNCHRONOUS one (a `SyncTreeHook`/`PostMergeHook` inside a synchronous
//! write). Written twice, the two would drift — AGENTS.md's *one rule, every
//! statement* — so each is written once, as an `async fn` over a [`Road`],
//! and the road decides only how a read is made and which pipeline a write
//! goes through:
//!
//! - [`Road::Awaited`]: `lookup` / `scan_all` / `load`, and the handler's
//!   pipeline's awaited writes, so a consumer that waits is awaited and a
//!   failed read is an `Err`, never an absence.
//! - [`Road::Sync`]: the synchronous reads the synchronous road made before
//!   (a failed read there is still an absence: that is the road step 5
//!   deletes), and the synchronous writes, through [`entity_store::Unhooked`]
//!   over the index — which on a peer is the dispatcher, so its own consumers
//!   run as they did. Every future on this road is ready, so
//!   [`on_the_sync_road`] completes it in one poll.

use std::future::Future;
use std::sync::Arc;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{LocationEntry, StoreError, WritePipeline};

use crate::handler::IdentityHandler;

/// Which write road a side effect runs on. See the module doc.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Road {
    /// Inside a synchronous write (step 5 deletes it).
    Sync,
    /// A handler, or an awaited write's consumer.
    Awaited,
}

/// Run a [`Road::Sync`] side effect to completion. Every read and write on
/// that road is synchronous, so the future is ready at its first poll; one
/// that is not (a medium whose index read waits even on the synchronous road)
/// is reported as a store error rather than blocked on — a sync caller cannot
/// wait, and a read it could not make is not an absence.
pub(crate) fn on_the_sync_road<T>(
    f: impl Future<Output = Result<T, StoreError>>,
) -> Result<T, StoreError> {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(out) => out,
        std::task::Poll::Pending => Err(StoreError::Internal(
            "identity: a read on the synchronous write road would wait; it was not made"
                .to_string(),
        )),
    }
}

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
    /// The pipeline a write on `road` goes through.
    pub(crate) fn pipeline_on(&self, road: Road) -> Arc<dyn WritePipeline> {
        match road {
            Road::Awaited => self.pipeline.clone(),
            Road::Sync => Arc::new(entity_store::Unhooked::new(self.location_index.clone())),
        }
    }

    /// The hash bound at `path`.
    pub(crate) async fn binding_on(
        &self,
        road: Road,
        path: &str,
    ) -> Result<Option<Hash>, StoreError> {
        match road {
            Road::Awaited => self.location_index.lookup(path).await,
            Road::Sync => Ok(self.sync_binding(path)),
        }
    }

    /// Every binding under `prefix`.
    pub(crate) async fn listing_on(
        &self,
        road: Road,
        prefix: &str,
    ) -> Result<Vec<LocationEntry>, StoreError> {
        match road {
            Road::Awaited => entity_store::scan_all(self.location_index.as_ref(), prefix).await,
            Road::Sync => Ok(self.sync_listing(prefix)),
        }
    }

    /// The body of `hash`.
    pub(crate) async fn body_on(
        &self,
        road: Road,
        hash: &Hash,
    ) -> Result<Option<Entity>, StoreError> {
        match road {
            Road::Awaited => self.content_store.load(hash).await,
            Road::Sync => Ok(self.sync_body(hash)),
        }
    }

    /// Bind `path → hash` on `road`; a bind that did not commit is an `Err`.
    pub(crate) async fn bind_on(
        &self,
        road: Road,
        path: &str,
        hash: Hash,
    ) -> Result<(), StoreError> {
        let pipeline = self.pipeline_on(road);
        let cascade = pipeline
            .set_async(path, hash, entity_store::EmitContext::default())
            .await;
        entity_handler::refused_as_store_error(&cascade, path)
    }

    /// Unbind `path` on `road`; a removal that did not commit is an `Err`.
    pub(crate) async fn unbind_on(&self, road: Road, path: &str) -> Result<(), StoreError> {
        let pipeline = self.pipeline_on(road);
        let (_, cascade) = pipeline
            .remove_async(path, entity_store::EmitContext::default())
            .await;
        entity_handler::refused_as_store_error(&cascade, path)
    }

    // step 5 deletes: the synchronous road's reads (a failed read there is an
    // absence, as it was; the awaited road reads through `lookup`).
    #[allow(clippy::disallowed_methods)]
    fn sync_binding(&self, path: &str) -> Option<Hash> {
        self.location_index.get(path)
    }

    // step 5 deletes: as `sync_binding`.
    #[allow(clippy::disallowed_methods)]
    fn sync_listing(&self, prefix: &str) -> Vec<LocationEntry> {
        self.location_index.list(prefix)
    }

    // step 5 deletes: as `sync_binding`.
    #[allow(clippy::disallowed_methods)]
    fn sync_body(&self, hash: &Hash) -> Option<Entity> {
        self.content_store.get(hash)
    }
}
