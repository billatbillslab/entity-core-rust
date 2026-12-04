//! Where this crate's tree writes go (PLAN-2026-11-18-a step 4).
//!
//! Through the awaited write pipeline when the handler was given one
//! ([`crate::LocalFilesHandler::with_pipeline`]): a write that does not land
//! is reported (`Err` with the refused cascade), never assumed. Without one,
//! through the synchronous writes, which report nothing, until step 5
//! deletes them.

use std::sync::Arc;

use entity_hash::Hash;
use entity_store::{CascadeResult, EmitContext, LocationIndex, WritePipeline};

#[derive(Clone)]
pub(crate) struct TreeWrites {
    pub(crate) index: Arc<dyn LocationIndex>,
    pub(crate) pipeline: Option<Arc<dyn WritePipeline>>,
}

impl TreeWrites {
    /// Bind `path` → `hash`. `Err(cascade)` when the write did not land; a
    /// halt (committed, a consumer stopped the chain) is `Ok`, as before.
    pub(crate) async fn bind(&self, path: &str, hash: Hash) -> Result<(), CascadeResult> {
        match &self.pipeline {
            Some(pipeline) => {
                let cascade = pipeline.set_async(path, hash, EmitContext::default()).await;
                if cascade.binding_committed {
                    Ok(())
                } else {
                    Err(cascade)
                }
            }
            None => {
                self.bind_unwired(path, hash);
                Ok(())
            }
        }
    }

    /// Unbind `path`. `Err(cascade)` when the removal did not land.
    pub(crate) async fn unbind(&self, path: &str) -> Result<(), CascadeResult> {
        match &self.pipeline {
            Some(pipeline) => {
                let (_, cascade) = pipeline.remove_async(path, EmitContext::default()).await;
                if cascade.binding_committed {
                    Ok(())
                } else {
                    Err(cascade)
                }
            }
            None => {
                self.unbind_unwired(path);
                Ok(())
            }
        }
    }

    // step 5 deletes: no pipeline wired, the synchronous write.
    #[allow(clippy::disallowed_methods)]
    pub(crate) fn bind_unwired(&self, path: &str, hash: Hash) {
        self.index.set(path, hash);
    }

    // step 5 deletes: no pipeline wired, the synchronous write.
    #[allow(clippy::disallowed_methods)]
    pub(crate) fn unbind_unwired(&self, path: &str) {
        self.index.remove(path);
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
