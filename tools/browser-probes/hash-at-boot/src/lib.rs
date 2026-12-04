//! Re-hash `count` distinct bodies of `size` bytes with `Hash::compute`, the
//! store's own content hash — the work hash-on-load adds over the resident
//! small-body set at boot. Bodies are built before the clock starts: at boot
//! they are already in wasm memory (the inline copy rides the index record).
use entity_hash::Hash;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = performance)]
    fn now() -> f64;
}

/// Milliseconds to hash `count` bodies of `size` bytes; the returned XOR of
/// first digest bytes keeps the loop from being optimized away.
#[wasm_bindgen]
pub fn hash_bodies(count: u32, size: u32) -> Vec<f64> {
    let bodies: Vec<Vec<u8>> = (0..count)
        .map(|i| {
            let mut b = vec![0u8; size as usize];
            b[..4].copy_from_slice(&i.to_le_bytes());
            b
        })
        .collect();
    let t0 = now();
    let mut sink = 0u8;
    for b in &bodies {
        sink ^= Hash::compute("probe/blob", b).digest()[0];
    }
    vec![now() - t0, sink as f64]
}
