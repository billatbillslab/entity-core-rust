//! The IndexedDB store's browser cases, **on a page** (the Direct arm's scope).
//! The cases live in `idb_cases/`; `idb_worker_browser.rs` runs the same ones
//! in a dedicated worker.

// Test code reads the index with its synchronous reads, which step 5 keeps.
#![allow(clippy::disallowed_methods)]
#![cfg(all(
    target_arch = "wasm32",
    feature = "wasm-idb-persist",
    feature = "testing"
))]

wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

mod idb_cases;
