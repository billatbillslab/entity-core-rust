//! DOMAIN-LOCAL-FILES v1.2 — `local/files` handler over EXTENSION-CONTENT v3.5.
//!
//! Spec: `entity-system-architecture` `specs/domains/DOMAIN-LOCAL-FILES.md`.
//!
//! Maps a host filesystem subtree into the entity tree. File bytes are
//! chunked via FastCDC + persisted through the CONTENT v3.5 substrate
//! (`system/content/blob` + `system/content/chunk`); file entities carry
//! a `system/hash` reference into the content store. Cross-handler
//! dedup is structural — the same bytes through any handler produce
//! the same blob and chunks.
//!
//! Surfaces:
//! - [`LocalFilesHandler`] — the `local/files` handler, registered at
//!   peer build via `core/peer`.
//! - [`reverse::start_reverse_write`] — wires the tree-change subscription
//!   for §5 reverse write (tree → filesystem).
//! - Types in [`types`] (every target) and config helpers in [`config`]
//!   (native).
//!
//! Two halves, split by target. The vocabulary — [`types`] (the `*Data`
//! structs, `TYPE_*` tags, `HANDLER_PATTERN` and the decoders a replica
//! reads with) and [`domain_types`] — is pure data and
//! compiles everywhere, so a wasm32 host can speak `local/files`' nouns
//! without hand-spelling them. The handler, watcher, reverse write, atomic
//! rename, stat cache and config helpers use `std::fs` and `notify` and
//! are native-only, each gated at its `mod` and its re-export.
//!
//! ⚠ A module added here is cross-target unless it is gated. `make wasm`
//! builds this crate for wasm32, so a native import in the vocabulary
//! half fails that lane rather than a consumer.

#[cfg(not(target_arch = "wasm32"))]
pub mod atomic;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod bound;
#[cfg(not(target_arch = "wasm32"))]
pub mod config;
pub mod domain_types;
#[cfg(not(target_arch = "wasm32"))]
pub mod handler;
#[cfg(not(target_arch = "wasm32"))]
pub mod operations;
#[cfg(not(target_arch = "wasm32"))]
pub mod reverse;
#[cfg(not(target_arch = "wasm32"))]
pub mod stat_cache;
pub mod types;
#[cfg(not(target_arch = "wasm32"))]
pub mod watcher;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod writes;

pub use domain_types::all_domain_types;
#[cfg(not(target_arch = "wasm32"))]
pub use stat_cache::StatCache;

#[cfg(not(target_arch = "wasm32"))]
pub use config::{file_skipped, matches_exclude, matches_include, resolve_fs_path, RootMapping};
#[cfg(not(target_arch = "wasm32"))]
pub use handler::LocalFilesHandler;
#[cfg(not(target_arch = "wasm32"))]
pub use reverse::start_reverse_write;
pub use types::{
    decode_hash_record, file_record_content, value_to_u64, AppFileData, DeletedData, DirectoryData,
    DirectoryEntryData, FileData, RootConfigData, WatchRequestData, WatcherConfigData,
    WriteRequestData, HANDLER_PATTERN, TYPE_APP_FILE, TYPE_DELETED, TYPE_DIRECTORY,
    TYPE_DIRECTORY_ENTRY, TYPE_FILE, TYPE_ROOT_CONFIG, TYPE_WATCHER_CONFIG, TYPE_WATCH_REQUEST,
    TYPE_WRITE_REQUEST,
};
