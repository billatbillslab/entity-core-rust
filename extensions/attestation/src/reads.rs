//! ⛔ **What the synchronous verification stack reads the store through**
//! (PLAN-2026-11-18-a step 5 (d1)).
//!
//! `verify_attestation_signature`, `is_attestation_live`, QUORUM's K-of-N and
//! `current_signer_set`, IDENTITY's `identity_verify_cert` and its lifecycle
//! walks are synchronous computations: they recurse, and they run inside
//! callbacks that cannot wait (QUORUM's registered verifier, a resolver). A
//! store whose reads may wait cannot answer one from inside them, so they read
//! through a [`StoreReads`] the ASYNC caller fills:
//! [`entity_store::read_ahead`] runs the computation, loads every body and
//! binding it asked for and did not have, and runs it again until it asks
//! for nothing new. A read that failed is the caller's `Err` (`500
//! storage_error`), never a statement that does not verify.
//!
//! ⚠ **A computation run under `read_ahead` runs once per pass: it must be
//! free of side effects.** Every predicate reached through a ctx is.

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{LocationEntry, ReadAhead};

/// A body and a binding, answered synchronously. `None` is *not held* / *not
/// bound* — under [`ReadAhead`], *not held yet*, and the pass is re-run.
pub trait StoreReads: Sync {
    /// The entity whose content hash is `h`.
    fn entity(&self, h: &Hash) -> Option<Entity>;
    /// The hash bound at `path`.
    fn locate(&self, path: &str) -> Option<Hash>;
    /// Every binding under `prefix`, in path order. Under [`ReadAhead`] a
    /// listing not read yet is empty and the pass is re-run; a listing that
    /// FAILED is the caller's `Err` (`500 storage_error`), never empty.
    fn list(&self, prefix: &str) -> Vec<LocationEntry>;
}

impl StoreReads for ReadAhead<'_> {
    fn entity(&self, h: &Hash) -> Option<Entity> {
        ReadAhead::entity(self, h)
    }
    fn locate(&self, path: &str) -> Option<Hash> {
        ReadAhead::locate(self, path)
    }
    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        ReadAhead::list(self, prefix)
    }
}

/// A [`StoreReads`] for rows: the waiting reads, polled once — a store whose
/// read would wait is a fixture error, and panics; a read that fails is an
/// absence (rows that measure a failed read drive the real entry point,
/// which reads ahead). Behind the `testing` feature, never in a build.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use std::future::Future;
    use std::sync::Arc;

    use entity_entity::Entity;
    use entity_hash::Hash;
    use entity_store::{ContentStore, LocationIndex};

    use super::StoreReads;

    /// See the module doc.
    pub struct ReadyReads {
        pub content_store: Arc<dyn ContentStore>,
        pub location_index: Arc<dyn LocationIndex>,
    }

    impl ReadyReads {
        pub fn new(
            content_store: Arc<dyn ContentStore>,
            location_index: Arc<dyn LocationIndex>,
        ) -> Self {
            Self {
                content_store,
                location_index,
            }
        }
    }

    fn ready<T>(f: impl Future<Output = T>) -> T {
        let mut f = std::pin::pin!(f);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match f.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(out) => out,
            std::task::Poll::Pending => panic!("ReadyReads: the fixture's store would wait"),
        }
    }

    /// [`StoreReads::entity`] over `content_store`, as [`ReadyReads`] reads
    /// it — for a fixture that implements [`StoreReads`] over stores it swaps.
    pub fn ready_entity(content_store: &dyn ContentStore, h: &Hash) -> Option<Entity> {
        ready(content_store.load(h)).ok().flatten()
    }

    /// [`StoreReads::locate`] over `location_index`, as [`ReadyReads`] reads it.
    pub fn ready_locate(location_index: &dyn LocationIndex, path: &str) -> Option<Hash> {
        ready(location_index.lookup(path)).ok().flatten()
    }

    /// [`StoreReads::list`] over `location_index`, as [`ReadyReads`] reads it.
    pub fn ready_list(
        location_index: &dyn LocationIndex,
        prefix: &str,
    ) -> Vec<entity_store::LocationEntry> {
        ready(entity_store::scan_all(location_index, prefix))
            .ok()
            .unwrap_or_default()
    }

    impl StoreReads for ReadyReads {
        fn entity(&self, h: &Hash) -> Option<Entity> {
            ready_entity(self.content_store.as_ref(), h)
        }
        fn locate(&self, path: &str) -> Option<Hash> {
            ready_locate(self.location_index.as_ref(), path)
        }
        fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
            ready_list(self.location_index.as_ref(), prefix)
        }
    }
}
