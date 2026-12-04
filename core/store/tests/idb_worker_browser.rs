//! The IndexedDB store's browser cases, **in a dedicated worker** — the scope
//! the Worker arm runs in once it uses this store instead of the OPFS journal
//! (`entity-browser-rust` `DESIGN-2026-11-16-b` §3, §8 q1). Same cases as
//! `idb_browser.rs`, which runs them on a page.

// Test code keeps `ContentStore::get` until step 5 deletes it (PLAN-2026-11-18-a step 3).
#![allow(clippy::disallowed_methods)]
#![cfg(all(
    target_arch = "wasm32",
    feature = "wasm-idb-persist",
    feature = "testing"
))]

wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_dedicated_worker);

mod idb_cases;

/// The runner reports both binaries as *"headless tests in Firefox"*, so this is
/// the only evidence the cases above ran in a worker and not on a page.
#[wasm_bindgen_test::wasm_bindgen_test]
fn these_cases_run_in_a_dedicated_worker() {
    let ctor = js_sys::Reflect::get(&js_sys::global(), &"constructor".into()).unwrap();
    let name = js_sys::Reflect::get(&ctor, &"name".into())
        .unwrap()
        .as_string();
    assert_eq!(name.as_deref(), Some("DedicatedWorkerGlobalScope"));
}
