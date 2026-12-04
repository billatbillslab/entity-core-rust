//! What a write-behind flusher does after a failed flush: how long it waits, and whether the
//! failure is *the disk is full*.
//!
//! Pure, so the native gate can test it; the IndexedDB flusher (`idb.rs`, wasm-only) calls it.
//!
//! **Why it exists.** The flusher retried every 500 ms, forever, and recorded the error as a fixed
//! string. A full disk was therefore a silent loop: the queued records (the person's writes) piled
//! up in memory, nothing said so, and the cause could not be told apart from any other failure.
//! Retrying is still right — the records are the person's data, and space can come back — so the
//! answer is to back off, and to classify the failure so it can be shown.

/// The first retry delay after a failed flush, in ms.
pub const RETRY_BASE_MS: u32 = 500;
/// The longest a flusher waits between retries, in ms.
pub const RETRY_MAX_MS: u32 = 30_000;

/// The delay before the next attempt, after `consecutive_failures` (≥ 1) failed flushes in a row:
/// 500 ms, doubling, capped at 30 s. Never zero, so a permanent failure cannot become a hot loop.
pub fn retry_delay_ms(consecutive_failures: u32) -> u32 {
    let doublings = consecutive_failures.saturating_sub(1).min(16);
    RETRY_BASE_MS
        .saturating_mul(1u32 << doublings)
        .min(RETRY_MAX_MS)
}

/// Is this flush error the storage quota? `error` is the failure as the flusher records it, which
/// leads with the `DOMException` name (`"QuotaExceededError: …"`). Firefox has also reported
/// quota as `NS_ERROR_DOM_QUOTA_REACHED`.
pub fn is_quota_error(error: &str) -> bool {
    error.contains("QuotaExceededError") || error.contains("NS_ERROR_DOM_QUOTA_REACHED")
}

/// What an aborted IndexedDB transaction failed of: its first request's error,
/// or the transaction's own. ⛔ An `AbortError` is never the cause when the
/// other names one (W-B5): aborting fires `AbortError` at every pending request
/// first, so an engine that records the quota on the TRANSACTION (not on a
/// request) left *"AbortError"* as the cause, and a full disk was not
/// [`is_quota_error`].
pub fn abort_cause(request: Option<String>, transaction: Option<String>) -> Option<String> {
    let real = |e: &Option<String>| e.as_deref().is_some_and(|e| !e.starts_with("AbortError"));
    match (real(&request), real(&transaction)) {
        (true, _) => request,
        (false, true) => transaction,
        (false, false) => request.or(transaction),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_backs_off_from_half_a_second_to_thirty_and_never_reaches_zero() {
        assert_eq!(
            retry_delay_ms(0),
            500,
            "0 is treated as the first failure, never as no wait"
        );
        assert_eq!(retry_delay_ms(1), 500);
        assert_eq!(retry_delay_ms(2), 1_000);
        assert_eq!(retry_delay_ms(4), 4_000);
        assert_eq!(retry_delay_ms(7), 30_000, "32 s is capped");
        assert_eq!(retry_delay_ms(u32::MAX), 30_000, "no overflow at any count");
    }

    #[test]
    fn quota_is_told_apart_from_other_failures() {
        assert!(is_quota_error(
            "QuotaExceededError: The quota has been exceeded."
        ));
        assert!(is_quota_error(
            "IDBTransaction abort: NS_ERROR_DOM_QUOTA_REACHED"
        ));
        assert!(!is_quota_error("AbortError: The transaction was aborted"));
        assert!(!is_quota_error("IDBTransaction abort"));
    }

    /// W-B5: an engine that puts the quota on the transaction, with every
    /// request answered `AbortError`, is a full disk.
    #[test]
    fn an_abort_error_is_never_the_cause_when_the_transaction_names_one() {
        let s = |v: &str| Some(v.to_string());
        let quota = "QuotaExceededError: the quota has been exceeded";
        let abort = "AbortError: the transaction was aborted";
        let cause = abort_cause(s(abort), s(quota)).unwrap();
        assert!(is_quota_error(&cause), "{cause}");
        assert_eq!(abort_cause(s(quota), s(abort)).as_deref(), Some(quota));
        assert_eq!(abort_cause(s(quota), None).as_deref(), Some(quota));
        assert_eq!(abort_cause(s(abort), None).as_deref(), Some(abort));
        assert_eq!(abort_cause(None, None), None);
    }
}
