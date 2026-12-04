//! **The copy a synchronous read answers from** (entity-browser-rust `B-161`,
//! `DESIGN-2026-11-18-a` §5; K-57).
//!
//! A render cannot await, and a store's body read can (`ContentStore::load`):
//! a body this store keeps on its medium and not in memory is only readable by
//! an await, and step 5 deletes the synchronous `ContentStore::get` that used
//! to answer `None` for it. So a synchronous read is answered here:
//!
//! - a body the store answers **at once** (every native store, and an
//!   IndexedDB store's in-memory bodies) is returned at once, as the
//!   synchronous `get` did — the awaited `load`, polled once;
//! - a body it can only read **later** answers `None` for this frame, the read
//!   runs spawned, and when it lands the body is kept here and
//!   [`generation`] advances, which is what a frame loop compares to rebuild
//!   what it draws (entity-browser-rust's `dom` frame loop does);
//! - a body whose read **failed** is [`HeldRead::Unreadable`] — never absent,
//!   which invites a write over it — and is read again after [`RETRY_AFTER`].
//!
//! ⭐ **One copy for the process, keyed by hash.** Content is addressed by its
//! hash, so a hash names the same bytes on every peer. A hit is returned only
//! after the asking store says it holds that hash (`ContentStore::has`), so
//! nothing a store does not hold is ever answered through it.
//!
//! ⛔ **But a read that FAILED, or one still in flight, is a fact about one
//! store**, not about the bytes: it is kept per store (keyed by the store and
//! the hash), so one medium's failure never answers for another's.
//!
//! ⚠ **What is kept is only what had to be waited for.** A body the store
//! answered at once is not copied: it is the store's to hold. The kept bytes
//! are bounded by [`CAPACITY_BYTES`], oldest out first.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::ContentStore;

/// The most body bytes the copy keeps; the oldest go first.
pub const CAPACITY_BYTES: usize = 64 * 1024 * 1024;

/// How long a failed read stands before it is read again.
pub const RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(5);

/// What a synchronous read of a held body can say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldRead {
    /// Here.
    Ready(Entity),
    /// Held, and still being read: draw *loading*, never write over it.
    Loading,
    /// ⛔ Held, and the read FAILED: draw an error. Not *loading*, and not
    /// *absent*.
    Unreadable,
    /// This store does not hold it.
    NotHeld,
}

impl HeldRead {
    /// The entity, when it is here.
    pub fn entity(self) -> Option<Entity> {
        match self {
            HeldRead::Ready(e) => Some(e),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Copy {
    kept: HashMap<Hash, Entity>,
    order: VecDeque<Hash>,
    bytes: usize,
    loading: HashSet<(StoreKey, Hash)>,
    failed: HashMap<(StoreKey, Hash), web_time::Instant>,
}

/// Which store a read was made of: the store's address, for as long as it
/// lives (a read in flight holds it).
type StoreKey = usize;

fn store_key(store: &Arc<dyn ContentStore>) -> StoreKey {
    Arc::as_ptr(store) as *const () as usize
}

impl Copy {
    fn keep(&mut self, entity: Entity) {
        let hash = entity.content_hash;
        if self.kept.contains_key(&hash) {
            return;
        }
        self.bytes += entity.data.len();
        self.kept.insert(hash, entity);
        self.order.push_back(hash);
        while self.bytes > CAPACITY_BYTES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(gone) = self.kept.remove(&oldest) {
                self.bytes -= gone.data.len();
            }
        }
    }
}

fn copy() -> &'static Mutex<Copy> {
    static COPY: OnceLock<Mutex<Copy>> = OnceLock::new();
    COPY.get_or_init(Default::default)
}

static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Advances each time a read that had to wait lands — kept, or failed. A frame
/// loop that compares it once per frame redraws what it showed as *loading*.
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Relaxed)
}

/// The body `hash` names, for a synchronous reader of `store`. See the module
/// doc for the four answers.
pub fn read_held(store: &Arc<dyn ContentStore>, hash: &Hash) -> HeldRead {
    if !store.has(hash) {
        return HeldRead::NotHeld;
    }
    let key = (store_key(store), *hash);
    {
        let mut c = copy().lock().unwrap();
        if let Some(e) = c.kept.get(hash) {
            return HeldRead::Ready(e.clone());
        }
        if c.loading.contains(&key) {
            return HeldRead::Loading;
        }
        if let Some(at) = c.failed.get(&key) {
            if at.elapsed() < RETRY_AFTER {
                return HeldRead::Unreadable;
            }
            c.failed.remove(&key);
        }
    }
    let (owned, h) = (store.clone(), *hash);
    let mut read = Box::pin(async move { owned.load(&h).await });
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match read.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(Ok(Some(e))) => HeldRead::Ready(e),
        // `has` said held and the store now says not: it went between the two.
        std::task::Poll::Ready(Ok(None)) => HeldRead::NotHeld,
        std::task::Poll::Ready(Err(e)) => {
            tracing::warn!(%hash, error = %e, "a held body could not be read");
            copy()
                .lock()
                .unwrap()
                .failed
                .insert(key, web_time::Instant::now());
            HeldRead::Unreadable
        }
        std::task::Poll::Pending => {
            copy().lock().unwrap().loading.insert(key);
            let spawned = spawn(async move {
                let landed = read.await;
                {
                    let mut c = copy().lock().unwrap();
                    c.loading.remove(&key);
                    match landed {
                        Ok(Some(e)) => c.keep(e),
                        Ok(None) => {}
                        Err(e) => {
                            tracing::warn!(hash = %h, error = %e, "a held body could not be read");
                            c.failed.insert(key, web_time::Instant::now());
                        }
                    }
                }
                GENERATION.fetch_add(1, Ordering::Relaxed);
            });
            if !spawned {
                // Nothing will finish the read: not marked, so the next ask
                // tries again rather than waiting on nothing for good.
                copy().lock().unwrap().loading.remove(&key);
            }
            HeldRead::Loading
        }
    }
}

/// Run the rest of a read that had to wait. `false` when it cannot be run.
#[cfg(target_arch = "wasm32")]
fn spawn(fut: impl std::future::Future<Output = ()> + 'static) -> bool {
    wasm_bindgen_futures::spawn_local(fut);
    true
}

/// Run the rest of a read that had to wait. `false` when it cannot be run.
#[cfg(not(target_arch = "wasm32"))]
fn spawn(fut: impl std::future::Future<Output = ()> + Send + 'static) -> bool {
    match tokio::runtime::Handle::try_current() {
        Ok(rt) => {
            rt.spawn(fut);
            true
        }
        Err(_) => {
            tracing::error!(
                "body copy: a native store made a read wait outside a runtime; it was not read"
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_store::testing::ColdBodiesStore;

    fn cold() -> (Arc<ColdBodiesStore>, Arc<dyn ContentStore>) {
        let s = Arc::new(ColdBodiesStore::new());
        let d: Arc<dyn ContentStore> = s.clone();
        (s, d)
    }

    #[test]
    fn a_body_the_store_answers_at_once_is_returned_and_not_kept() {
        let (_, store) = cold();
        let e = Entity::new("app/test/small", b"small".to_vec()).unwrap();
        let h = store.put(e.clone()).unwrap();
        assert_eq!(read_held(&store, &h), HeldRead::Ready(e));
        assert!(!copy().lock().unwrap().kept.contains_key(&h));
    }

    #[test]
    fn a_hash_the_store_does_not_hold_is_not_held() {
        let (_, store) = cold();
        let h = Entity::new("app/test/elsewhere", b"x".to_vec())
            .unwrap()
            .content_hash;
        assert_eq!(read_held(&store, &h), HeldRead::NotHeld);
    }

    /// ⛔ Held and unreadable is its own answer, never *not held*.
    #[test]
    fn a_held_body_that_cannot_be_read_is_unreadable() {
        let (raw, store) = cold();
        let h = store
            .put(Entity::new("app/test/broken", b"broken".to_vec()).unwrap())
            .unwrap();
        raw.make_unreadable(h);
        assert_eq!(read_held(&store, &h), HeldRead::Unreadable);
        assert_eq!(
            read_held(&store, &h),
            HeldRead::Unreadable,
            "not read again at once"
        );
    }

    /// A hit in the copy is answered only to a store that holds the hash.
    #[test]
    fn a_kept_body_is_not_answered_to_a_store_that_does_not_hold_it() {
        let e = Entity::new("app/test/kept", b"kept elsewhere".to_vec()).unwrap();
        copy().lock().unwrap().keep(e.clone());
        let (_, store) = cold();
        assert_eq!(read_held(&store, &e.content_hash), HeldRead::NotHeld);
        store.put(e.clone()).unwrap();
        assert_eq!(read_held(&store, &e.content_hash), HeldRead::Ready(e));
    }

    /// A store whose every `load` waits once — what IndexedDB does for a body
    /// it keeps on its medium.
    struct WaitsOnce(entity_store::MemoryContentStore);

    struct YieldOnce(bool);
    impl Future for YieldOnce {
        type Output = ();
        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<()> {
            if self.0 {
                std::task::Poll::Ready(())
            } else {
                self.0 = true;
                cx.waker().wake_by_ref();
                std::task::Poll::Pending
            }
        }
    }

    impl ContentStore for WaitsOnce {
        fn put(&self, e: Entity) -> Result<Hash, entity_store::StoreError> {
            self.0.put(e)
        }
        #[allow(clippy::disallowed_methods)] // the trait's own synchronous form
        fn get(&self, h: &Hash) -> Option<Entity> {
            self.0.get(h)
        }
        fn has(&self, h: &Hash) -> bool {
            self.0.has(h)
        }
        fn load<'a>(&'a self, h: &'a Hash) -> entity_store::LoadFuture<'a> {
            Box::pin(async move {
                YieldOnce(false).await;
                self.0.load(h).await
            })
        }
        fn remove(&self, h: &Hash) -> bool {
            self.0.remove(h)
        }
        fn len(&self) -> usize {
            self.0.len()
        }
    }

    /// ⭐ A read that has to wait answers *loading* for this frame, runs
    /// spawned, and when it lands is kept and the generation advances; the
    /// next synchronous read is answered from the copy.
    #[tokio::test(flavor = "current_thread")]
    async fn a_read_that_waits_is_loading_then_kept_and_the_generation_advances() {
        let store: Arc<dyn ContentStore> =
            Arc::new(WaitsOnce(entity_store::MemoryContentStore::new()));
        let e = Entity::new("app/test/cold", b"read later".to_vec()).unwrap();
        let h = store.put(e.clone()).unwrap();
        let before = generation();

        assert_eq!(read_held(&store, &h), HeldRead::Loading);
        assert_eq!(
            read_held(&store, &h),
            HeldRead::Loading,
            "one read in flight, not two"
        );
        for _ in 0..16 {
            if generation() > before {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(generation() > before, "the landing is announced");
        assert_eq!(read_held(&store, &h), HeldRead::Ready(e));
    }

    /// ⛔ One store's failed read is not another's: the same bytes in a store
    /// that reads them are answered.
    #[test]
    fn a_failed_read_in_one_store_does_not_answer_for_another() {
        let (raw, broken) = cold();
        let (_, fine) = cold();
        let e = Entity::new("app/test/two-media", b"same bytes, two media".to_vec()).unwrap();
        let h = broken.put(e.clone()).unwrap();
        fine.put(e.clone()).unwrap();
        raw.make_unreadable(h);
        assert_eq!(read_held(&broken, &h), HeldRead::Unreadable);
        assert_eq!(read_held(&fine, &h), HeldRead::Ready(e));
    }
}
