//! What a JavaScript exception says, for the browser stores.

use wasm_bindgen::{JsCast, JsValue};

/// A browser failure as `"<Name>: <message>"`: the `DOMException`'s own name is
/// what a person, and `flush_policy::is_quota_error`, can act on. Never the
/// `Debug` of a `JsValue`, which carries the whole JS stack — 4 KB of it once
/// went into a banner (`B-153`).
pub(crate) fn js_failure(e: &JsValue) -> String {
    if let Some(d) = e.dyn_ref::<web_sys::DomException>() {
        return format!("{}: {}", d.name(), d.message());
    }
    if let Some(err) = e.dyn_ref::<js_sys::Error>() {
        return format!(
            "{}: {}",
            String::from(err.name()),
            String::from(err.message())
        );
    }
    e.as_string().unwrap_or_else(|| format!("{e:?}"))
}
