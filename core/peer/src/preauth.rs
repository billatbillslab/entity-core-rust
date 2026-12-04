//! §4.10 (e), (f) and (g) — a responder's pre-authentication bounds — and the
//! drain that closes a refused `authenticate` (§4.2).
//!
//! ⛔ **(e)–(h) are MUSTs since `0.8.3.26`, and this tree enforced none of
//! them until `-42-A` DRAFT 6.** No cross-impl row could see three of the four:
//! (e), (f) and (h) turn on values a responder declares and no wire carries, and
//! (g)'s rows (go's `session_42a_g_authenticate_past_g_no_byte`, P4-a's and
//! P4-c's controls) arrived only with `-42-A`. go's R-02d-1 found (g) missing by
//! named search; reading for it found the other three. (h) looked built: a
//! comment on `renew` read it as *"the per-session budget"* every EXECUTE
//! passes, which is not what (h) bounds.
//!
//! **What each bound is, here:**
//!
//! | bound | declared | past it |
//! |---|---|---|
//! | (e) sessions not yet authenticated | [`PRE_AUTH_SESSION_BOUND`] | the **oldest** is dropped, no byte (the SHOULD) |
//! | (f) accept → the decision on the first `authenticate` | [`PRE_AUTH_DECISION_DEADLINE`] | no byte |
//! | (g) bytes before establishment | [`PRE_ESTABLISHMENT_BYTE_BOUND`] | no byte |
//! | (h) handshakes begun per second | [`HANDSHAKES_PER_SECOND`], [`HANDSHAKES_PER_SOURCE_PER_SECOND`] | no byte; `renew` `429 rate_limited` |
//! | a refused session: its refusal's write, `CLOSE` and drain, from the decision | [`REFUSAL_DRAIN_DEADLINE`] | the session ends (0.8.4 §4.2) |
//!
//! ⚠ **(f) bounds what the SENDER controls: everything up to the `authenticate`
//! having been read.** The decision itself is local work under one store scope
//! (`connection::handle_connection`), and cancelling a scope mid-commit is a
//! worse failure than the bound prevents, so it is not raced against the clock.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::sync::Notify;

use crate::session_link::{SessionReader, SessionWriter};
use crate::PeerError;

/// §4.10(g): bytes received before establishment (RECOMMENDED 64 KiB).
pub const PRE_ESTABLISHMENT_BYTE_BOUND: u64 = 64 * 1024;

/// §4.10(f): accept to the decision on the session's first `authenticate`
/// (RECOMMENDED 10 s).
pub const PRE_AUTH_DECISION_DEADLINE: Duration = Duration::from_secs(10);

/// §4.10(e): sessions whose initiator is not yet authenticated — a refused one
/// still draining included, since its initiator never was (DRAFT 6 §4.2).
pub const PRE_AUTH_SESSION_BOUND: usize = 256;

/// §4.10(h): handshakes begun per second, in total. `connect:renew` counts
/// too, and past it is `429 rate_limited`. The value is go's, so a check set
/// that settles past one window means the same at both seats.
pub const HANDSHAKES_PER_SECOND: u32 = 1000;

/// §4.10(h)'s SHOULD: handshakes begun per second from one source — an IPv4
/// address, or an IPv6 /64.
pub const HANDSHAKES_PER_SOURCE_PER_SECOND: u32 = 200;

/// 0.8.4 §4.2's declared deadline for a refused `authenticate`: from the
/// decision, the refusal's write, the `CLOSE`'s and the drain (§4.0's
/// RECOMMENDED 30 s for the drain). 10 s: an honest initiator answers our
/// `CLOSE` within a round trip, and every second here is a slot of (e) held by
/// a party this peer has just refused.
pub const REFUSAL_DRAIN_DEADLINE: Duration = Duration::from_secs(10);

/// The largest unit any binding this peer serves reads whole (DRAFT 6 §4.0):
/// an `ecs` or `plain` transport message, `len16` plus 65,535. A `tls13`
/// record (at most 5 + 2^14 + 256) is smaller.
///
/// ⭐ **Why this is the backstop and not (g) itself.** The `authenticate`'s last
/// byte inside (g) puts the end of the unit carrying it at most one unit past
/// (g), and nothing past that unit is read before the decision. So more raw
/// input than (g) plus one unit proves the `authenticate` ended past (g) —
/// without waiting for a frame that may be 16 MiB long.
const LARGEST_UNIT_READ_WHOLE: u64 = 2 + 65_535;

/// What (g) has seen, shared between the raw reader that counts it and the
/// handshake that judges it.
#[derive(Debug, Default)]
pub struct PreauthGauge {
    read: AtomicU64,
    /// Set until the `authenticate` is decided. While set, raw input past (g)
    /// plus one unit is refused, and a `tls13` responder reads one record at a
    /// time. Cleared, the counter is inert: neither a session nor a refusal's
    /// drain counts toward (g).
    armed: AtomicBool,
}

impl PreauthGauge {
    /// A gauge counting toward (g), for a responder's session from its first
    /// byte.
    pub fn armed() -> Arc<Self> {
        Arc::new(Self {
            read: AtomicU64::new(0),
            armed: AtomicBool::new(true),
        })
    }

    /// A gauge that bounds nothing — for a caller of the public
    /// `respond_any`, which never judges an `authenticate`.
    pub fn inert() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Raw bytes read from the transport since the session's first.
    pub fn read(&self) -> u64 {
        self.read.load(Ordering::Acquire)
    }

    pub fn is_armed(&self) -> bool {
        self.armed.load(Ordering::Acquire)
    }

    /// The `authenticate` is decided: nothing after it counts.
    pub fn disarm(&self) {
        self.armed.store(false, Ordering::Release);
    }
}

/// §4.10(g)'s count at the frame's end: every raw byte read, less what the unit
/// that carried the `authenticate`'s last byte carries after it — whatever is
/// still held, unread, above the transport.
///
/// ⛔ **DRAFT 6 / K-02c-2: the unit's protection counts, the bytes it carries
/// after the `authenticate` do not** — a later message's `len16 ‖ type` and a
/// whole `CLOSE` included. Every one of those is held above the raw counter
/// (in the session reader, or in rustls under `tls13`), so subtracting what is
/// held gives back exactly them and leaves the tag, `tls13`'s inner type and
/// padding, counted.
pub(crate) fn counted_through_the_authenticate(
    gauge: &PreauthGauge,
    reader: &SessionReader,
) -> u64 {
    gauge.read().saturating_sub(reader.held_past_read())
}

/// A raw transport reader that counts every byte toward (g).
pub(crate) struct Counted {
    inner: Box<dyn AsyncRead + Unpin + Send>,
    gauge: Arc<PreauthGauge>,
}

impl Counted {
    pub(crate) fn new(inner: Box<dyn AsyncRead + Unpin + Send>, gauge: Arc<PreauthGauge>) -> Self {
        Self { inner, gauge }
    }
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let me = &mut *self;
        let poll = Pin::new(&mut me.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = poll {
            let n = (buf.filled().len() - before) as u64;
            let total = me.gauge.read.fetch_add(n, Ordering::AcqRel) + n;
            if me.gauge.is_armed() && total > PRE_ESTABLISHMENT_BYTE_BOUND + LARGEST_UNIT_READ_WHOLE
            {
                return Poll::Ready(Err(io::Error::other(
                    "§4.10(g): the input before establishment ran past the bound by more than \
                     one unit, so the authenticate ends past it",
                )));
            }
        }
        poll
    }
}

/// §4.10(e)'s table: the sessions this peer holds whose initiator is not yet
/// authenticated, oldest first.
#[derive(Debug)]
pub struct PreauthSlots {
    bound: usize,
    inner: Mutex<SlotsInner>,
}

#[derive(Debug, Default)]
struct SlotsInner {
    next: u64,
    live: std::collections::VecDeque<(u64, Arc<Notify>)>,
}

impl PreauthSlots {
    pub fn new(bound: usize) -> Arc<Self> {
        Arc::new(Self {
            bound: bound.max(1),
            inner: Mutex::new(SlotsInner::default()),
        })
    }

    /// Take a slot for a session just accepted. At the bound the OLDEST is told
    /// to end (§4.10(e)'s SHOULD): refusing the newest instead would let a
    /// sender that opens the bound's worth of sessions and stays silent lock
    /// every honest initiator out for (f)'s whole length.
    pub fn admit(self: &Arc<Self>) -> PreauthSlot {
        let mut g = self.inner.lock().expect("preauth slots");
        while g.live.len() >= self.bound {
            if let Some((_, oldest)) = g.live.pop_front() {
                // A stored permit: the evicted session sees it at its next
                // await, whether or not it is waiting now.
                oldest.notify_one();
            }
        }
        let id = g.next;
        g.next += 1;
        let notify = Arc::new(Notify::new());
        g.live.push_back((id, Arc::clone(&notify)));
        PreauthSlot {
            id,
            notify,
            slots: Arc::clone(self),
        }
    }

    /// How many sessions hold a slot now.
    pub fn held(&self) -> usize {
        self.inner.lock().expect("preauth slots").live.len()
    }
}

/// One session's place in (e). Dropped — at establishment, or as the session
/// ends — it frees the place.
#[derive(Debug)]
pub struct PreauthSlot {
    id: u64,
    notify: Arc<Notify>,
    slots: Arc<PreauthSlots>,
}

impl PreauthSlot {
    /// Resolves when (e) drops this session.
    pub async fn evicted(&self) {
        self.notify.notified().await
    }
}

impl Drop for PreauthSlot {
    fn drop(&mut self) {
        if let Ok(mut g) = self.slots.inner.lock() {
            g.live.retain(|(id, _)| *id != self.id);
        }
    }
}

/// §4.10(h)'s counter: one wall-clock second at a time, in total and per
/// source.
#[derive(Debug, Default)]
pub struct HandshakeRate {
    inner: Mutex<RateWindow>,
}

#[derive(Debug, Default)]
struct RateWindow {
    second: u64,
    total: u32,
    per: std::collections::HashMap<String, u32>,
}

impl HandshakeRate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Count one handshake begun — or one `connect:renew` — against `source`
    /// ([`source_key`]; empty where no source was observed, and then only the
    /// total applies). `false` past either bound, and then nothing is counted.
    pub fn admit(&self, source: &str) -> bool {
        self.admit_at(Self::now_second(), source)
    }

    /// The wall-clock second a window is keyed by.
    pub fn now_second() -> u64 {
        web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    /// [`Self::admit`] in a given second — so a row is not at the mercy of a
    /// second rolling over mid-row.
    pub fn admit_at(&self, second: u64, source: &str) -> bool {
        let mut w = self.inner.lock().expect("handshake rate");
        if w.second != second {
            *w = RateWindow {
                second,
                ..RateWindow::default()
            };
        }
        let from = w.per.get(source).copied().unwrap_or(0);
        if w.total >= HANDSHAKES_PER_SECOND
            || (!source.is_empty() && from >= HANDSHAKES_PER_SOURCE_PER_SECOND)
        {
            return false;
        }
        w.total += 1;
        if !source.is_empty() {
            w.per.insert(source.to_string(), from + 1);
        }
        true
    }
}

/// What a handshake counts against: the IP of an `ip:port` remote address, and
/// for IPv6 its /64. Anything that is not one (a memory or relay transport's
/// label) counts as itself.
pub fn source_key(remote_addr: &str) -> String {
    let host = match remote_addr.parse::<std::net::SocketAddr>() {
        Ok(sa) => sa.ip(),
        Err(_) => match remote_addr.parse::<std::net::IpAddr>() {
            Ok(ip) => ip,
            Err(_) => return remote_addr.to_string(),
        },
    };
    match host {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0).to_string() + "/64"
        }
    }
}

/// Run `fut` inside the pre-authentication bounds: until `deadline`, and until
/// (e) drops the session. Either end is a close with **no byte** — the caller
/// returns, and nothing is written.
pub(crate) async fn within<F: Future>(
    slot: &PreauthSlot,
    deadline: web_time::Instant,
    fut: F,
) -> Result<F::Output, PeerError> {
    use futures_util::future::{select, Either};
    let evicted = Box::pin(slot.evicted());
    let bounded = Box::pin(crate::remote::until_deadline(deadline, fut));
    match select(evicted, bounded).await {
        Either::Left(_) => Err(PeerError::ConnectionError(
            "§4.10(e): the oldest session not yet authenticated, dropped at the bound; ended \
             with no byte"
                .into(),
        )),
        Either::Right((Ok(out), _)) => Ok(out),
        Either::Right((Err(()), _)) => Err(PeerError::ConnectionError(
            "§4.10(f): no decided authenticate by the deadline; ended with no byte".into(),
        )),
    }
}

/// ⛔ **A refused `authenticate` is closed as §4.0 closes a session** (`-42-A`
/// DRAFT 6 §4.2): the coded refusal has been written; this sends `CLOSE`, then
/// drains — *"discarding each transport message as it reads it and assembling
/// no frame"* — and ends **only** at the initiator's `CLOSE`, the transport's
/// end, a message §4.0 ends a session on, the drain deadline, or (e) dropping
/// the session.
///
/// ⚠ **Neither (f) nor (g) ends it.** (f) was met at the decision; (g) bounds
/// what a responder holds, and a drain holds nothing. Ending at either closes
/// the transport with input unread, and the reset that follows can destroy the
/// refusal already sent — go's R-02f-1 measured exactly that here: the probe's
/// next write after our `CLOSE` failed *"connection reset by peer"*, because
/// this function did not exist and the caller returned straight after `CLOSE`.
///
/// Then the writer is shut down: a FIN under `ecs` and `plain`, `close_notify`
/// under `tls13` — the binding's own end, which no rule reads (§4.0).
///
/// ⛔ **The refusal's write is inside the deadline, and the deadline counts
/// from `decided`** (0.8.4 §4.2: *"the responder MUST end the refused session
/// within a finite time it declares, the refusal's write and the `CLOSE`'s
/// included"*, counted *"no later than the responder's decision"*). The
/// refusal was written by the caller with no timer and the deadline started
/// here, after it, so an initiator that never reads held the session — and a
/// slot of (e) — for as long as it liked (go `-03-a` R-03a-1). Past the
/// deadline the future is dropped and the caller returns, which drops the
/// transport: an abort, not a close that waits for unsent bytes.
pub(crate) async fn close_refused(
    writer: &mut SessionWriter,
    reader: &mut SessionReader,
    slot: &PreauthSlot,
    decided: web_time::Instant,
    refusal: Option<&[u8]>,
) {
    let deadline = decided + REFUSAL_DRAIN_DEADLINE;
    let _ = within(slot, deadline, async {
        // ⚠ A refusal that fails to write still gets the `CLOSE` attempt: a
        // counterparty gone away is not this peer's failure to report.
        if let Some(frame) = refusal {
            let _ = entity_wire::write_frame(writer, frame).await;
        }
        if writer.send_close().await.is_err() {
            return;
        }
        // Reading through the session reader is the drain DRAFT 6 names: it
        // opens one transport message at a time (so a message that fails to
        // open ends it), reads the initiator's `CLOSE` as EOF, and the bytes go
        // to scratch — nothing parses a frame length, so no frame's size or
        // shape can end it.
        let mut scratch = vec![0u8; 16 * 1024];
        loop {
            match reader.read(&mut scratch).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = writer.shutdown().await;
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⛔ **(e): at the bound the OLDEST is told to end**, and a slot dropped
    /// frees its place.
    #[tokio::test]
    async fn at_the_bound_the_oldest_session_is_dropped() {
        let slots = PreauthSlots::new(2);
        let oldest = slots.admit();
        let second = slots.admit();
        assert_eq!(slots.held(), 2);

        let third = slots.admit();
        assert_eq!(slots.held(), 2, "the bound holds");
        let far = web_time::Instant::now() + Duration::from_secs(60);
        let ended = within(&oldest, far, std::future::pending::<()>()).await;
        assert!(
            ended.is_err_and(|e| e.to_string().contains("4.10(e)")),
            "the oldest is ended by (e)"
        );
        let short = web_time::Instant::now() + Duration::from_millis(20);
        assert!(
            within(&second, short, std::future::pending::<()>())
                .await
                .is_err_and(|e| e.to_string().contains("4.10(f)")),
            "the second is not evicted: it ends at its deadline, not by (e)"
        );

        drop(third);
        assert_eq!(slots.held(), 1, "a dropped slot frees its place");
        drop(oldest);
        assert_eq!(
            slots.held(),
            1,
            "an evicted slot was already out of the table"
        );
    }

    /// ⛔ **(h): 200 per source and 1000 in total per second, and a new second
    /// starts both again.** A refused attempt counts nothing.
    #[test]
    fn h_bounds_a_source_and_the_total_per_second() {
        let rate = HandshakeRate::new();
        for _ in 0..HANDSHAKES_PER_SOURCE_PER_SECOND {
            assert!(rate.admit_at(7, "198.51.100.1"));
        }
        assert!(!rate.admit_at(7, "198.51.100.1"), "past the source's bound");
        assert!(rate.admit_at(7, "198.51.100.2"), "another source is not");
        for i in 0..(HANDSHAKES_PER_SECOND - HANDSHAKES_PER_SOURCE_PER_SECOND - 1) {
            assert!(rate.admit_at(7, &format!("192.0.2.{}", i % 250)));
        }
        assert!(
            !rate.admit_at(7, ""),
            "past the total, an unsourced attempt too"
        );
        assert!(
            !rate.admit_at(7, "203.0.113.9"),
            "past the total, a fresh source too"
        );
        assert!(
            rate.admit_at(8, "198.51.100.1"),
            "a new second starts again"
        );
    }

    #[test]
    fn a_source_is_the_ip_and_an_ipv6_source_its_64() {
        assert_eq!(source_key("198.51.100.1:4433"), "198.51.100.1");
        assert_eq!(source_key("[2001:db8:1:2:3::9]:80"), "2001:db8:1:2::/64");
        assert_eq!(
            source_key("[2001:db8:1:2:ffff::1]:81"),
            source_key("[2001:db8:1:2:3::9]:80"),
            "one /64, one source"
        );
        assert_eq!(source_key("memory"), "memory");
    }

    /// ⛔ **(g)'s backstop: raw input past (g) plus one unit fails the read while
    /// armed, and nothing does once the `authenticate` is decided.**
    #[tokio::test]
    async fn the_counter_refuses_past_g_and_one_unit_only_while_armed() {
        let past = (PRE_ESTABLISHMENT_BYTE_BOUND + LARGEST_UNIT_READ_WHOLE + 1) as usize;
        for armed in [true, false] {
            let gauge = PreauthGauge::armed();
            if !armed {
                gauge.disarm();
            }
            let input: Box<dyn AsyncRead + Unpin + Send> =
                Box::new(std::io::Cursor::new(vec![0u8; past]));
            let mut counted = Counted::new(input, Arc::clone(&gauge));
            let mut sink = Vec::new();
            let read = counted.read_to_end(&mut sink).await;
            assert_eq!(read.is_err(), armed, "armed={armed}");
            if !armed {
                assert_eq!(gauge.read(), past as u64, "every byte counted");
            }
        }
    }
}
