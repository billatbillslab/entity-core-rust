//! ⛔ **ONE SESSION ROW, ONE WRITER, FROM ITS READ TO ITS COMMIT** (post-`0.8.3.39`
//! -B DRAFT 2 B1, §4.2: a granter recording a fresh handshake token for an
//! identity revokes *"in the same step"* every live handshake token it has
//! recorded for that identity).
//!
//! The row at `/{local}/system/peer/session/{hex}` is the slot that names the
//! one live token, and three roads read-modify-write the whole of it:
//! [`crate::connection::mint_or_reuse_handshake_token`] (`minted_capability`),
//! the dialer's `held_capability` write, and `connect:renew`'s rewrite of it.
//! Each spans several `.await`s. Unserialized, two authenticates for one
//! identity read the same prior, each revoked only it, and **both fresh tokens
//! stayed live** — go's `B1-a` measured 2 honored of 6 here, 3 runs of 3. A
//! held-side write racing a mint restored a stale `minted_capability`, which
//! leaves the new token live and named by nothing, so no later mint revokes it.
//!
//! ⚠ **The guard is held until the write is COMMITTED, not merely issued**: a
//! deferred store (SQLite, IndexedDB, OPFS) keeps a scope's writes pending and
//! invisible to every other scope, so a lock dropped at the `put` lets the next
//! holder read the row as it was. Every holder that writes calls
//! `entity_store::scope::commit_now` before the guard drops.
//!
//! Keyed by the row's full path, which names the local peer, so peers sharing a
//! process never contend; an entry lives while some holder or waiter does.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, Weak};

/// Held for one read-modify-write-commit of one session row.
pub(crate) struct SlotGuard {
    _held: tokio::sync::OwnedMutexGuard<()>,
}

type Slots = Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>;

fn slots() -> &'static Slots {
    static SLOTS: OnceLock<Slots> = OnceLock::new();
    SLOTS.get_or_init(Default::default)
}

/// Wait for the session row at `path`, and hold it until the guard drops.
pub(crate) async fn lock(path: &str) -> SlotGuard {
    let slot = {
        let mut map = slots().lock().unwrap_or_else(|p| p.into_inner());
        match map.get(path).and_then(Weak::upgrade) {
            Some(slot) => slot,
            None => {
                map.retain(|_, w| w.strong_count() > 0);
                let slot = Arc::new(tokio::sync::Mutex::new(()));
                map.insert(path.to_string(), Arc::downgrade(&slot));
                slot
            }
        }
    };
    SlotGuard {
        _held: slot.lock_owned().await,
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_path_is_held_by_one_holder_and_another_path_is_free() {
        let first = lock("/p/system/peer/session/aa").await;
        // Another row is not contended.
        let _other = lock("/p/system/peer/session/bb").await;
        let waiter = tokio::spawn(async {
            let _g = lock("/p/system/peer/session/aa").await;
        });
        // Long enough for an unexcluded waiter to have finished.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!waiter.is_finished(), "a second holder of one row waits");
        drop(first);
        waiter.await.unwrap();
    }
}
