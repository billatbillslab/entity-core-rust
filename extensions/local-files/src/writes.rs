//! Where this crate's tree writes go (PLAN-2026-11-18-a steps 4–5).
//!
//! Through the awaited write pipeline the handler writes through
//! ([`crate::LocalFilesHandler::with_pipeline`]): a write that does not land
//! is reported (`Err` with the refused cascade), never assumed.

use std::sync::Arc;

use entity_hash::Hash;
use entity_store::{CascadeResult, EmitContext, WritePipeline};

#[derive(Clone)]
pub(crate) struct TreeWrites {
    pub(crate) pipeline: Arc<dyn WritePipeline>,
}

impl TreeWrites {
    /// Bind `path` → `hash`. `Err(cascade)` when the write did not land; a
    /// halt (committed, a consumer stopped the chain) is `Ok`, as before.
    pub(crate) async fn bind(&self, path: &str, hash: Hash) -> Result<(), CascadeResult> {
        let cascade = self
            .pipeline
            .set_async(path, hash, EmitContext::default())
            .await;
        if cascade.binding_committed {
            Ok(())
        } else {
            Err(cascade)
        }
    }

    /// Unbind `path`. `Err(cascade)` when the removal did not land.
    pub(crate) async fn unbind(&self, path: &str) -> Result<(), CascadeResult> {
        let (_, cascade) = self
            .pipeline
            .remove_async(path, EmitContext::default())
            .await;
        if cascade.binding_committed {
            Ok(())
        } else {
            Err(cascade)
        }
    }
}

/// A refused write as a handler's answer: the refusal's own pair.
pub(crate) fn refused(cascade: &CascadeResult, what: &str) -> entity_handler::HandlerResult {
    entity_handler::write_refusal_result(cascade, what).unwrap_or_else(|| {
        entity_handler::HandlerResult::error(
            entity_handler::STATUS_INTERNAL_ERROR,
            entity_handler::error_entity("storage_error", &format!("{what}: refused")),
        )
    })
}
