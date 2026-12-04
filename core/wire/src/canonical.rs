//! Whole-frame canonical-ECF admission — the receive boundary's `[MUST]`
//! (`ENTITY-CORE-PROTOCOL` §1.11, §4.7; `ENTITY-CBOR-ENCODING` §9.2;
//! 0.8.2.27, 0.8.3.23 / ECF 1.10).
//!
//! §1.11 is the normative home and it is an *admission* rule, not a decoding
//! preference: a conformant peer *"accepts only canonical conformant bytes at
//! the boundary"* and MUST NOT *"accept any byte sequence at the boundary that
//! is not canonical ECF."* §9.2 item 1 gives the code — **`400
//! non_canonical_ecf`** — and item 2 says the tag rule is *one member of that
//! class*, not the class.
//!
//! ⛔ **This tree ran the tag member only, and that has been a conformance gap
//! since `0.8.2.27` — not new work and not optional.** `cbor_item_end`'s major-6
//! arm refused tags at any depth, so the one member with a test was total while
//! **non-minimal integers, indefinite lengths, out-of-order map keys,
//! non-shortest floats and duplicate keys were all admitted**. A decoder running
//! only a tag check admits every other member of the class. Arch's
//! `ROUTING-2026-09-16-h` told this cohort the non-tag members were *"optional
//! new work"*; `ROUTING-2026-10-02-a` §3.1 withdraws that in terms.
//!
//! ## Why a walk over the raw frame, and not the decode path's walk
//!
//! The tag check lives in [`super::cbor_item_end`] because that walk was
//! happening regardless and only one arm's disposition changed. This check
//! cannot ride there, for two reasons that are both about **totality**:
//!
//! - **Map-key order and duplicates are properties of a map, not of an item.**
//!   `decode_envelope` iterates the envelope's own top-level map by hand, so
//!   its keys never pass through `cbor_item_end` as a group at all. The
//!   envelope map is exactly the position 0.8.3.23 was filed about.
//! - **The frame is the unit §1.11 binds.** *"At the boundary"* means the bytes
//!   that arrived, whole — before the envelope becomes a request, and including
//!   the bytes no field of ours happens to read. A check that only visits what
//!   the decoder dereferences is a check with a blind spot that grows every
//!   time a field is added.
//!
//! So this is one total pass over the raw frame at ingress, called from
//! [`super::decode_envelope`] before any field is interpreted. Every inbound
//! path — TCP, http-live, http-connection, relay-forwarder — reaches that
//! function, which is why the check is installed there rather than at four call
//! sites that can each forget it.
//!
//! ## ⚠ The `a1` split, which is wire-observable
//!
//! §4.11 `CORE-PREADMISSION-REFUSAL-1` arm **(a1)** and this class are different
//! answers to different inputs, and 0.8.3.23 pins the line between them:
//!
//! - bytes that **do not decode as CBOR at all** → `400 invalid_request`;
//! - bytes that **decode and are not canonical** → `400 non_canonical_ecf`.
//!
//! So this walker is deliberately **conservative about structure**: anything
//! that is not well-formed CBOR — a truncated head, a reserved additional-info
//! value, a payload running past the end — returns [`WireError::CborDecode`] and
//! lands on `invalid_request`. Only a well-formed-but-non-canonical encoding
//! returns [`WireError::NonCanonicalEcf`]. Getting this backwards sends an
//! honest caller to the wrong remedy: *re-encode canonically* is useless advice
//! to a peer whose frame was truncated in transit.
//!
//! ⚠ **ECF 1.11 draws that line itself, and it MOVED one member.** The
//! normative sentence is the boundary, not this paragraph's examples:
//!
//! > **Not well-formed** → `invalid_request`: truncated (including after a tag
//! > head), a reserved additional-information value (28–30), a two-byte simple
//! > value below 32. **Well-formed but not ECF** → `non_canonical_ecf`: a tag, an
//! > indefinite length, a non-minimal head, a non-shortest float, a non-canonical
//! > NaN, keys out of order, duplicate keys, invalid UTF-8 in a text string,
//! > `undefined`, and any unassigned simple value.
//!
//! **`invalid UTF-8` used to be listed above as a structural refusal and is now
//! the non-canonical arm** — this file said so in a comment and answered
//! `invalid_request`, and so did go and py: the whole cohort shipped the
//! pre-1.11 reading. `undefined` and the unassigned simple values were
//! **admitted** outright. All three were measured against our live peer by
//! `entity-core-go`, two as `merge_p6_*` reds and one as a 20-second silence;
//! the sweep is `every_non_canonical_member_is_refused_with_its_own_code`, and
//! the two arms are deliberately checked by two tests so a member cannot move
//! between them unnoticed.
//!
//! ## No false positive on our own encoder's output
//!
//! Every rule here is checked against `entity_ecf`'s writer rather than against
//! a second statement of the rule — floats by re-encoding through
//! [`entity_ecf::encode_cbor_float`], key order by the same *(encoded length,
//! then lexicographic)* comparison `encode_map` sorts with. It is a gate test,
//! not a claim: `a_frame_our_own_encoder_produced_is_always_canonical` drives
//! the encoder's output back through this walker.

use crate::WireError;

/// Maximum CBOR nesting depth accepted at the boundary.
///
/// ⛔ **A recursion bound, and it is a liveness control rather than a
/// conformance one.** This walk is recursive and runs on attacker-supplied
/// bytes *before* admission, so without a bound a frame that is a few hundred
/// bytes of nested array heads — `9F`-style nesting costs the attacker one byte
/// per level — overflows the stack and aborts the process. That is the shape of
/// the remote DoS `entity-core-py` reported on a null-byte path
/// (`ROUTING-2026-10-01-b`): cheap to send, fatal to receive, and reachable
/// pre-authentication.
///
/// ⛔ **64, §4.10(d)'s recommended default, and THIS IS OUR DECLARED BOUND**
/// (`-41-B` G1-d, 2026-11-30). It was 128 and declared nowhere, so a checker
/// that reads the table (64) sent a 65-deep `authenticate` that we answered as
/// ordinary traffic. Matching the table is the declaration an outside checker
/// can measure without being told a number. Legitimate frames are single
/// digits deep — envelope → `included` → entity → `data` → a handler's own
/// nesting — and 64 is far below the ~10k frames that threaten an 8 MiB stack.
///
/// ⚠ **Depth counts array, map and tag HEADS, the outermost being 1**
/// (§4.10(d)); a scalar adds none. Both walkers carry a 0-based `depth` for
/// the item they are at, so a container at `depth` d is at §4.10(d) depth
/// `d + 1`, and the refusal is [`container_too_deep`].
pub(crate) const MAX_DEPTH: usize = 64;

/// The message every §4.10(d) refusal carries, so
/// [`crate::is_nesting_bound_error`] can tell it from any other `CborDecode`
/// without a new `WireError` variant (the enum is matched exhaustively
/// downstream, and a variant is a breaking change).
pub(crate) const NESTING_BOUND_MSG: &str = "CBOR nesting deeper than the §4.10(d) bound";

/// A container or tag head (major 4, 5, 6) at 0-based `depth` exceeds the
/// bound when its §4.10(d) depth, `depth + 1`, does.
pub(crate) fn container_too_deep(major: u8, depth: usize) -> Option<WireError> {
    (matches!(major, 4..=6) && depth + 1 > MAX_DEPTH)
        .then(|| WireError::CborDecode(format!("{NESTING_BOUND_MSG} of {MAX_DEPTH}")))
}

/// Refuse any frame that is not canonical ECF — the whole class, at every
/// position in the frame `[MUST]` (§1.11; ECF §9.2).
///
/// `Ok(())` means the bytes are admissible; the caller then decodes them
/// normally. See the module docs for the `invalid_request` /
/// `non_canonical_ecf` split and why it is wire-observable.
pub fn require_canonical_ecf(frame: &[u8]) -> Result<(), WireError> {
    let end = walk(frame, 0, 0)?;
    // Trailing bytes after the root item are not a canonicity defect — the
    // frame simply is not one CBOR item. That is a structural fact, so it takes
    // `invalid_request` per the (a1) split above.
    if end != frame.len() {
        return Err(WireError::CborDecode(format!(
            "frame has {} trailing byte(s) after its root CBOR item",
            frame.len() - end
        )));
    }
    Ok(())
}

/// One decoded CBOR head.
struct Head {
    major: u8,
    /// The 5-bit additional-info field, kept because minimality is a property
    /// of *which* form encoded the argument, not of the argument's value.
    ai: u8,
    value: u64,
    size: usize,
}

/// Parse and canonicity-check one CBOR head.
fn head(data: &[u8], offset: usize) -> Result<Head, WireError> {
    if offset >= data.len() {
        return Err(WireError::CborDecode(
            "unexpected EOF parsing CBOR head".into(),
        ));
    }
    let first = data[offset];
    let major = first >> 5;
    let ai = first & 0x1F;

    let (value, size) = match ai {
        n @ 0..=23 => (n as u64, 1usize),
        24 => (read_be(data, offset, 1)?, 2),
        25 => (read_be(data, offset, 2)?, 3),
        26 => (read_be(data, offset, 4)?, 5),
        27 => (read_be(data, offset, 8)?, 9),
        28..=30 => {
            // Not well-formed CBOR in any profile — RFC 8949 reserves these.
            // Structural, so `invalid_request`.
            return Err(WireError::CborDecode(format!(
                "CBOR additional-info {ai} is reserved (major {major})"
            )));
        }
        _ => {
            // ai == 31.
            return match major {
                // Indefinite-length byte/text/array/map. **Well-formed CBOR and
                // not canonical** — ECF §4.1 requires definite lengths — so this
                // is the class, not the framing arm.
                2..=5 => Err(WireError::NonCanonicalEcf {
                    offset,
                    reason: "indefinite-length item; ECF requires definite lengths \
                             (ENTITY-CBOR-ENCODING §4.1)",
                }),
                // Major 7 ai 31 is `break`. We never descend into an
                // indefinite-length container (the arm above refuses its head),
                // so any break reaching here is a stray one — not well-formed.
                // Majors 0, 1 and 6 have no ai-31 form at all.
                _ => Err(WireError::CborDecode(format!(
                    "CBOR additional-info 31 is not well-formed for major {major}"
                ))),
            };
        }
    };

    // **Minimal argument encoding** (ECF §4.1 Rule 1; RFC 8949 §4.2.1). The
    // argument must use the shortest form that holds it. Major 7's ai 25/26/27
    // are float payloads rather than integer arguments, so their "minimality"
    // is Rule 4's shortest-float question and is checked in `walk`.
    if major != 7 {
        let minimal_ai = match value {
            0..=23 => 0, // encodable directly in the ai field
            24..=0xFF => 24,
            0x100..=0xFFFF => 25,
            0x1_0000..=0xFFFF_FFFF => 26,
            _ => 27,
        };
        let used_ai = if ai <= 23 { 0 } else { ai };
        if used_ai != minimal_ai {
            return Err(WireError::NonCanonicalEcf {
                offset,
                reason: "non-minimal integer argument; ECF requires the shortest \
                         encoding that holds the value (ENTITY-CBOR-ENCODING §4.1)",
            });
        }
    }

    Ok(Head {
        major,
        ai,
        value,
        size,
    })
}

/// Read an `n`-byte big-endian argument following the head byte at `offset`.
fn read_be(data: &[u8], offset: usize, n: usize) -> Result<u64, WireError> {
    let start = offset + 1;
    let end = start
        .checked_add(n)
        .ok_or_else(|| WireError::CborDecode("CBOR head length overflow".into()))?;
    if end > data.len() {
        return Err(WireError::CborDecode(format!(
            "EOF reading CBOR {}-byte argument",
            n
        )));
    }
    let mut acc = 0u64;
    for b in &data[start..end] {
        acc = (acc << 8) | (*b as u64);
    }
    Ok(acc)
}

/// Walk one CBOR item, enforcing canonical ECF. Returns the item's end offset.
fn walk(data: &[u8], offset: usize, depth: usize) -> Result<usize, WireError> {
    if depth > MAX_DEPTH {
        return Err(WireError::CborDecode(format!(
            "{NESTING_BOUND_MSG} of {MAX_DEPTH}"
        )));
    }
    let h = head(data, offset)?;
    if let Some(e) = container_too_deep(h.major, depth) {
        return Err(e);
    }
    let after_head = offset + h.size;

    match h.major {
        // Unsigned / negative integer — the head is the whole item, and its
        // minimality was checked above.
        0 | 1 => Ok(after_head),

        // Byte string / text string.
        2 | 3 => {
            let end = after_head
                .checked_add(h.value as usize)
                .ok_or_else(|| WireError::CborDecode("CBOR string length overflow".into()))?;
            if end > data.len() {
                return Err(WireError::CborDecode(
                    "CBOR string/bytes runs past end of frame".into(),
                ));
            }
            // §9.2 item 5 (ECF 1.11): invalid UTF-8 in a text string is
            // `400 non_canonical_ecf`, **not** the structural arm.
            //
            // ⚠ **This moved, and the comment it replaced had the old reading.**
            // Until 1.11 it read *"invalid UTF-8 makes the item not well-formed,
            // so it is the structural arm"* and answered `invalid_request`. The
            // 1.11 line that governs is explicit: *"Not well-formed →
            // `invalid_request`: truncated (including after a tag head), a
            // reserved additional-information value (28–30), a two-byte simple
            // value below 32. Well-formed but not ECF → `non_canonical_ecf`: …
            // invalid UTF-8 in a text string, `undefined`, and any unassigned
            // simple value."* Bad UTF-8 *is* well-formed CBOR — the head and the
            // length are intact and the item's extent is known — so the remedy
            // is *re-encode canonically*, which is what `non_canonical_ecf`
            // tells the sender. go measured us at `invalid_request` here
            // (`merge_p6_invalid_utf8_refused`) and so did py; the whole cohort
            // had the pre-1.11 reading.
            if h.major == 3 && std::str::from_utf8(&data[after_head..end]).is_err() {
                return Err(WireError::NonCanonicalEcf {
                    offset,
                    reason: "CBOR text string is not valid UTF-8",
                });
            }
            Ok(end)
        }

        // Array.
        4 => {
            let mut cursor = after_head;
            for _ in 0..h.value {
                cursor = walk(data, cursor, depth + 1)?;
            }
            Ok(cursor)
        }

        // Map — the only item with an ordering rule of its own.
        5 => {
            let mut cursor = after_head;
            // The previous key's ENCODED bytes. Ordering is over the encoding,
            // not over the decoded key, which is why the raw slice is what is
            // retained.
            let mut prev_key: Option<&[u8]> = None;
            for _ in 0..h.value {
                let key_start = cursor;
                let key_end = walk(data, key_start, depth + 1)?;
                let key = &data[key_start..key_end];

                if let Some(prev) = prev_key {
                    match key_order(prev, key) {
                        std::cmp::Ordering::Less => {}
                        // ⛔ Equal encodings are the SAME key — §9.2 item 4,
                        // "reject duplicate map keys". Reported distinctly
                        // because a duplicate key is a different authoring bug
                        // from a sort-order bug, and the caller's remedy
                        // differs.
                        std::cmp::Ordering::Equal => {
                            return Err(WireError::NonCanonicalEcf {
                                offset: key_start,
                                reason: "duplicate map key (ENTITY-CBOR-ENCODING §9.2 item 4)",
                            })
                        }
                        std::cmp::Ordering::Greater => {
                            return Err(WireError::NonCanonicalEcf {
                                offset: key_start,
                                reason: "map keys out of ECF order; keys sort by encoded \
                                         length, then lexicographically — RFC 8949 §4.2.3 \
                                         length-first, NOT §4.2.1 bytewise \
                                         (ENTITY-CORE-PROTOCOL §1.3)",
                            })
                        }
                    }
                }

                cursor = walk(data, key_end, depth + 1)?;
                prev_key = Some(key);
            }
            Ok(cursor)
        }

        // Tag — refused at every position in the frame (ECF §6.3; 0.8.3.23).
        //
        // Kept as the typed `CborTag` rather than folded into
        // `NonCanonicalEcf`: both carry `400 non_canonical_ecf`, but the tag
        // member is the one with a pinned cross-impl vector and its own
        // `preadmission_disposition` arm, and collapsing it would make a
        // regression in the tag rule read as a generic canonicity failure.
        6 => {
            // ⚠ **Truncation wins over the tag rule, and ECF 1.11 names this
            // cell by hand**: *"Not well-formed → `invalid_request`: truncated
            // (**including after a tag head**)…"*. A frame that ends at the tag
            // head has no tagged item to object to, so it is the structural
            // refusal, not the policy one. Swept in from the same normative
            // sentence as the simple-value arms rather than left for a later
            // vector to find — the pointer we were routed named `undefined`.
            if after_head >= data.len() {
                return Err(WireError::CborDecode(
                    "CBOR frame is truncated after a tag head".into(),
                ));
            }
            Err(WireError::CborTag { offset })
        }

        // Simple values and floats.
        7 => {
            match h.ai {
                // ⛔ **ECF admits exactly three simple values — `false` (20),
                // `true` (21) and `null` (22) — and every other one is
                // `400 non_canonical_ecf`** (ECF 1.11 §9.2; `F7` row: *"undefined
                // — not an ECF value: encoders MUST NOT emit it; decoders refuse
                // it"*, and *"every simple value other than false, true and null
                // is likewise not ECF"*).
                //
                // ⚠ **The arm this replaced admitted all of `0..=23`, and the
                // comment argued for it:** *"the rest are well-formed and are
                // not members of the non-canonical class … a type check
                // downstream is the right place to object to an `undefined`
                // where a bool was declared."* That was the pre-1.11 reading and
                // it was wrong in a way a same-side test could not see: nothing
                // we encode emits `undefined` or an unassigned simple, so no
                // round-trip ever presented one. go measured both — a merge leaf
                // carrying `0xF7` was **admitted 200** here, and one carrying
                // `0xE0` got no response at all.
                //
                // Deferring to "a type check downstream" is also the wrong shape
                // for a §1.11 boundary rule: the boundary refuses the bytes, and
                // a value whose in-memory representation differs between
                // implementations must never reach a type check at all. Admitting
                // it and objecting later is exactly what §1.11 forbids —
                // *"accepts only canonical conformant bytes at the boundary."*
                20..=22 => Ok(after_head),
                0..=19 => Err(WireError::NonCanonicalEcf {
                    offset,
                    reason: "CBOR unassigned simple value (ECF admits only false, true, null)",
                }),
                23 => Err(WireError::NonCanonicalEcf {
                    offset,
                    reason: "CBOR `undefined` is not an ECF value (ECF 1.11 §9.2)",
                }),
                // One-byte simple value. Two dispositions on one head, and the
                // split is RFC 8949 well-formedness:
                // - below 32 the immediate form is mandatory, so the encoding is
                //   **not well-formed** → `invalid_request` (1.11 names this
                //   case explicitly: *"a two-byte simple value below 32"*);
                // - 32..=255 is well-formed and **unassigned**, so it is the
                //   non-canonical arm with every other simple value above.
                24 => {
                    if h.value < 32 {
                        Err(WireError::CborDecode(
                            "CBOR simple value < 32 encoded in the two-byte form".into(),
                        ))
                    } else {
                        Err(WireError::NonCanonicalEcf {
                            offset,
                            reason:
                                "CBOR unassigned simple value (ECF admits only false, true, null)",
                        })
                    }
                }
                // Floats — ECF §4.1 Rule 4 (shortest encoding preserving the
                // value) and Rule 4a (exact bytes for the special values).
                25..=27 => {
                    check_float(data, offset, h.ai)?;
                    Ok(after_head)
                }
                // 28..=31 were already handled in `head`.
                _ => unreachable!("ai 28..=31 is rejected while parsing the head"),
            }
        }

        _ => Err(WireError::CborDecode(format!(
            "unknown CBOR major type {}",
            h.major
        ))),
    }
}

/// ECF map-key ordering: **encoded length first, then lexicographic over the
/// encoded bytes** (`ENTITY-CORE-PROTOCOL` §1.3; ECF §4.1 Rule 2).
///
/// ⚠ **This is RFC 8949 §4.2.3, not §4.2.1**, and the difference is invisible
/// until a frame carries keys of two different CBOR major types: `h'0000000000'`
/// sorts *after* `"a"` here and *before* it under bytewise ordering. It is the
/// same comparison `entity_ecf::encode_map` sorts with, deliberately written the
/// same way, because a decoder that checks a different order than the encoder
/// emits rejects its own output.
fn key_order(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    match a.len().cmp(&b.len()) {
        std::cmp::Ordering::Equal => a.cmp(b),
        other => other,
    }
}

/// Rule 4 / Rule 4a: a float MUST use the shortest encoding that preserves its
/// value, and the special values MUST use their exact canonical bytes.
///
/// Detected by **re-encoding through our own writer and comparing**, which is
/// ECF §9.2's own stated detection mechanism (*"re-encode to ECF and
/// compare"*) and makes a false positive on our own output impossible by
/// construction.
fn check_float(data: &[u8], offset: usize, ai: u8) -> Result<(), WireError> {
    let non_canonical = |reason: &'static str| WireError::NonCanonicalEcf { offset, reason };

    let value: f64 = match ai {
        25 => {
            // Half-precision is already the narrowest width, so the only
            // canonicity question is Rule 4a: a NaN MUST be the canonical quiet
            // NaN `F9 7E00`. Decoding f16 to f64 and re-encoding would answer
            // the same question through a conversion this function does not
            // otherwise need.
            let bits = u16::from_be_bytes([data[offset + 1], data[offset + 2]]);
            let exp = (bits >> 10) & 0x1F;
            let frac = bits & 0x3FF;
            if exp == 0x1F && frac != 0 && bits != 0x7E00 {
                return Err(non_canonical(
                    "non-canonical NaN; ECF Rule 4a pins the quiet NaN to F9 7E00",
                ));
            }
            return Ok(());
        }
        26 => f32::from_bits(u32::from_be_bytes([
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
            data[offset + 4],
        ])) as f64,
        27 => f64::from_bits(u64::from_be_bytes([
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
            data[offset + 4],
            data[offset + 5],
            data[offset + 6],
            data[offset + 7],
            data[offset + 8],
        ])),
        _ => return Ok(()),
    };

    // A NaN at f32/f64 width is non-canonical on two counts at once (width and
    // payload), and `encode_cbor_float` would normalise it to `F9 7E00` — so the
    // byte comparison below already catches it. Named separately only so the
    // diagnostic says which rule was broken.
    if value.is_nan() {
        return Err(non_canonical(
            "non-canonical NaN; ECF Rule 4a pins the quiet NaN to F9 7E00",
        ));
    }

    let mut canonical = Vec::with_capacity(9);
    entity_ecf::encode_cbor_float(&mut canonical, value);
    let actual = &data[offset..offset + 1 + float_payload_len(ai)];
    if actual != canonical.as_slice() {
        return Err(non_canonical(
            "non-shortest float; ECF Rule 4 requires the shortest encoding that \
             preserves the value",
        ));
    }
    Ok(())
}

fn float_payload_len(ai: u8) -> usize {
    match ai {
        25 => 2,
        26 => 4,
        _ => 8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode_envelope, encode_envelope, WireError};
    use entity_entity::{Entity, Envelope};

    /// Every member of §9.2's class, each driven at the **whole-frame** level
    /// the boundary binds at, with the member named.
    ///
    /// ⚠ **The fixtures are deliberately shapes our own encoder cannot author.**
    /// A test whose input the codec could have produced is not measuring
    /// admission, it is measuring the codec — which is the same-side
    /// round-trip trap `AGENTS.md` names: encoder and decoder agree on the
    /// wrong thing and both tests pass.
    #[test]
    fn every_non_canonical_member_is_refused_with_its_own_code() {
        // Each: (label, bytes, the member we expect to be named).
        let cases: &[(&str, &[u8])] = &[
            // {"v": 1} with the 1 written in the two-byte form — this is the
            // exact fixture arch found go's `merge_noncanonical_byte_fidelity`
            // asserting **200** on (ROUTING-2026-10-02-a §3.2), and the input
            // that crashed py's peer.
            ("non-minimal integer", &[0xA1, 0x61, b'v', 0x18, 0x01]),
            // Non-minimal LENGTH argument: a 1-char text with a 2-byte head.
            ("non-minimal length argument", &[0x78, 0x01, b'x']),
            // Indefinite-length map.
            ("indefinite-length map", &[0xBF, 0x61, b'a', 0x01, 0xFF]),
            // Indefinite-length text string.
            ("indefinite-length text", &[0x7F, 0x61, b'x', 0xFF]),
            // {"b": 1, "a": 2} — keys out of order (same length, lexicographic).
            (
                "keys out of order",
                &[0xA2, 0x61, b'b', 0x01, 0x61, b'a', 0x02],
            ),
            // {"aa": 1, "b": 2} — LENGTH-first order violated: "b" is shorter
            // and must come first. A bytewise (RFC 8949 §4.2.1) checker would
            // also catch this one; the discriminating case is below.
            (
                "longer key before shorter",
                &[0xA2, 0x62, b'a', b'a', 0x01, 0x61, b'b', 0x02],
            ),
            // {"a": 1, "a": 2} — duplicate key (§9.2 item 4).
            ("duplicate key", &[0xA2, 0x61, b'a', 0x01, 0x61, b'a', 0x02]),
            // 1.5 as float64 when float16 (F9 3E00) preserves it exactly.
            (
                "non-shortest float64",
                &[0xFB, 0x3F, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            ),
            // 1.5 as float32 when float16 preserves it exactly.
            ("non-shortest float32", &[0xFA, 0x3F, 0xC0, 0x00, 0x00]),
            // A non-canonical quiet NaN — Rule 4a pins it to F9 7E00.
            ("non-canonical NaN", &[0xF9, 0x7E, 0x01]),
            // ---------------------------------------------------------------
            // ECF 1.11 (P-6) — the three members this walker ADMITTED, swept
            // from the normative sentence rather than from the pointer.
            //
            // ⛔ **`undefined` was admitted 200 here**, measured by go against
            // our live peer (`merge_p6_undefined_refused`). The arm that
            // admitted it argued *"a type check downstream is the right place
            // to object"* — the wrong shape for a §1.11 boundary rule.
            ("undefined", &[0xF7]),
            ("undefined inside a map", &[0xA1, 0x61, b'v', 0xF7]),
            // ⛔ **And `0xE0` got NO RESPONSE AT ALL** — a 20 s timeout while
            // our peer kept serving (`merge_p6_unassigned_simple_refused`). A
            // pre-admission refusal owes a coded frame (§4.11).
            ("unassigned simple value E0", &[0xE0]),
            (
                "unassigned simple value E0 in a map",
                &[0xA1, 0x61, b'v', 0xE0],
            ),
            // The whole unassigned immediate range, both ends, so the arm is
            // pinned as a RANGE and not as the one byte go happened to send.
            ("unassigned simple value 0", &[0xE0]),
            ("unassigned simple value 19", &[0xF3]),
            // The two-byte form at 32 and at 255: well-formed (the immediate
            // form cannot express them) and unassigned, so non-canonical —
            // whereas `f8 18` below 32 is the NOT-well-formed sibling and sits
            // in `undecodable_bytes_stay_invalid_request_not_non_canonical`.
            ("two-byte unassigned simple 32", &[0xF8, 0x20]),
            ("two-byte unassigned simple 255", &[0xF8, 0xFF]),
            // ⚠ **Moved HERE from the `invalid_request` sweep by ECF 1.11.**
            // Bad UTF-8 is well-formed CBOR — head and length intact, extent
            // known — so the remedy is *re-encode canonically*. go measured us
            // (and py) at `invalid_request`: the whole cohort had the pre-1.11
            // reading (`merge_p6_invalid_utf8_refused`).
            ("invalid utf-8 in a text string", &[0x61, 0xFF]),
            (
                "invalid utf-8 inside a map value",
                &[0xA1, 0x61, b'v', 0x61, 0xFF],
            ),
            ("invalid utf-8 in a map KEY", &[0xA1, 0x61, 0xFF, 0x01]),
            // A lone surrogate — valid-looking three-byte UTF-8 that Rust's
            // `from_utf8` rejects. Sibling input, same arm; included because
            // `0xFF` is a shape no encoder emits and a reader could take the
            // row to be about stray bytes rather than about UTF-8.
            ("lone surrogate in a text string", &[0x63, 0xED, 0xA0, 0x80]),
        ];

        for (label, bytes) in cases {
            match require_canonical_ecf(bytes) {
                Err(WireError::NonCanonicalEcf { .. }) => {}
                other => panic!(
                    "{label}: MUST be refused as NonCanonicalEcf (400 non_canonical_ecf, \
                     ENTITY-CBOR-ENCODING §9.2) — got {other:?}"
                ),
            }
        }
    }

    /// ⭐ **The ordering rule is RFC 8949 §4.2.3 length-first, and this is the
    /// pair that tells it apart from §4.2.1 bytewise** (ECF §4.1 Rule 2,
    /// Appendix E `map_keys`: *"at least one vector MUST discriminate the two
    /// orderings"*).
    ///
    /// `h'0000000000'` (head `45`) sorts **after** `"a"` (head `61`) under
    /// length-first and **before** it under bytewise. A decoder that inherited
    /// a library's RFC 8949 §4.2.1 "canonical" mode passes every pure-text
    /// vector and fails exactly here — which is why the pure-text rows above
    /// cannot stand in for this one.
    #[test]
    fn key_ordering_is_length_first_not_bytewise() {
        // {"a": 1, h'0000000000': 2} — correct under length-first.
        let length_first = [
            0xA2, 0x61, b'a', 0x01, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        ];
        assert!(
            require_canonical_ecf(&length_first).is_ok(),
            "length-first order is the ECF order and MUST be admitted — a decoder \
             refusing this has inherited RFC 8949 §4.2.1 bytewise ordering"
        );

        // The same two entries in bytewise order — non-canonical here.
        let bytewise = [
            0xA2, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x61, b'a', 0x01,
        ];
        assert!(
            matches!(
                require_canonical_ecf(&bytewise),
                Err(WireError::NonCanonicalEcf { .. })
            ),
            "bytewise key order is NOT ECF order (§1.3) and MUST be refused"
        );
    }

    /// ⛔ **The `(a1)` split, and it is wire-observable** (§4.11
    /// `CORE-PREADMISSION-REFUSAL-1`; 0.8.3.23). Bytes that do not decode at
    /// all are `400 invalid_request`; bytes that decode and are not canonical
    /// are `400 non_canonical_ecf`. Answering the first code for the second
    /// input tells an honest caller its frame is broken when its encoder is.
    #[test]
    fn undecodable_bytes_stay_invalid_request_not_non_canonical() {
        let cases: &[(&str, &[u8])] = &[
            ("truncated head", &[0x18]),
            ("text runs past end", &[0x63, b'a']),
            ("reserved additional-info 28", &[0x1C]),
            ("trailing bytes after the root item", &[0x01, 0x01]),
            // ⛔ **1.11 names this cell by hand and truncation WINS over the
            // tag rule**: *"truncated (including after a tag head)."* A frame
            // ending at the tag head has no tagged item to object to.
            ("truncated after a tag head", &[0xC1]),
            // 1.11: *"a two-byte simple value below 32"* — the immediate form
            // is mandatory there, so the encoding is not well-formed. Its
            // sibling (`f8 20`, value 32) is well-formed-but-unassigned and
            // sits in the non-canonical row below.
            ("two-byte simple value below 32", &[0xF8, 0x18]),
        ];
        // ⚠ **`invalid utf-8 in a text string` was a row HERE and ECF 1.11
        // moved it** to `non_canonical_ecf` — see the non-canonical sweep. It
        // is called out rather than silently deleted: the whole cohort shipped
        // the pre-1.11 reading, and a reader comparing this list against go's
        // or py's needs to know this row moved rather than vanished.
        for (label, bytes) in cases {
            match require_canonical_ecf(bytes) {
                Err(WireError::CborDecode(_)) => {}
                other => panic!(
                    "{label}: un-decodable bytes take 400 invalid_request, NOT \
                     non_canonical_ecf — got {other:?}"
                ),
            }
        }
    }

    /// A tag keeps its own typed error so the tag rule's own regression stays
    /// legible, but it is the same class and the same code.
    #[test]
    fn a_tag_is_still_the_typed_tag_error() {
        assert!(matches!(
            require_canonical_ecf(&[0xC0, 0xA0]),
            Err(WireError::CborTag { .. })
        ));
    }

    /// ⭐ **0.8.3.23's own position: a tag OUTSIDE every `data` field.** Arch
    /// read this seat as *"not measured"*, and a go peer answered `200` to it.
    /// The envelope map is not a data field, so a checker scoped to *"a
    /// data-field position"* — §6.3's shorthand, read without its definition —
    /// walks straight past this frame.
    #[test]
    fn a_tag_at_the_envelope_position_is_refused() {
        // {"root": <entity>, "x": 0(1)} — a tag in the envelope map itself,
        // outside every entity and every `data` field.
        let entity = Entity::new("test/x", entity_ecf::to_ecf(&entity_ecf::text("v"))).unwrap();
        let good = encode_envelope(&Envelope::new(entity));
        assert!(
            decode_envelope(&good).is_ok(),
            "control: the untagged envelope must decode, or the fixture proves nothing"
        );

        // Splice a tagged extra member into the envelope map. Key "x" is
        // 1 byte; "root" is 4 — so "x" sorts first under length-first order.
        let mut tagged = vec![0xA2, 0x61, b'x', 0xC0, 0x01];
        tagged.extend_from_slice(&good[1..]); // drop the original A1 map head
        assert!(
            matches!(decode_envelope(&tagged), Err(WireError::CborTag { .. })),
            "a tag in the ENVELOPE map is the same member with the same code (0.8.3.23)"
        );
    }

    /// ⭐ **The CONVERSE of the gate below, and it carries a consequence
    /// somewhere else in the tree.** That one says *everything our encoder
    /// writes is admissible*; this one says **every admissible frame is a fixed
    /// point of our encoder** — decode it and write it back and the bytes are
    /// identical.
    ///
    /// This is canonical ECF's defining property (a canonical encoding is
    /// *unique*, so a canonical encoder is the identity on canonical input), and
    /// it is what §10.3's *re-encode-and-compare* detection rests on. It is
    /// asserted rather than assumed because of what it costs elsewhere:
    ///
    /// ⛔ **`core/tree`'s `canonical_fidelity_entity` depends on this being
    /// true.** §5.4's byte-fidelity row used to need a fixture that was
    /// admissible *and* lossy, because a decode+re-encode could silently rewrite
    /// entity `data`. `0.8.3.24` refused `undefined` — the last such value — so
    /// that fixture class is now **empty**, and the fidelity row's M1/M2
    /// mutations became unreachable defects rather than undetected ones. The
    /// emptiness is load-bearing. If a codec bump or an ECF revision ever makes
    /// some admissible value lossy again, byte infidelity becomes a live defect
    /// again *with no fixture left in `core/tree` to catch it* — and nothing
    /// would say so. **This test is that alarm**, which is why it sweeps values
    /// rather than one.
    #[test]
    fn an_admissible_frame_is_a_fixed_point_of_our_encoder() {
        // Hand-written admissible frames, deliberately NOT encoder output —
        // the sibling gate already covers that direction, and a fixed-point
        // claim proved only over our own output is circular.
        let admissible: &[(&str, &[u8])] = &[
            ("float16 1.0", &[0xa1, 0x61, 0x76, 0xf9, 0x3c, 0x00]),
            ("float16 -0.0", &[0xa1, 0x61, 0x76, 0xf9, 0x80, 0x00]),
            ("float16 NaN", &[0xa1, 0x61, 0x76, 0xf9, 0x7e, 0x00]),
            ("float16 Inf", &[0xa1, 0x61, 0x76, 0xf9, 0x7c, 0x00]),
            (
                "float64 past f32 range",
                &[
                    0xa1, 0x61, 0x76, 0xfb, 0x7e, 0x3c, 0xf5, 0x6e, 0x8b, 0x8f, 0x0b, 0x4f,
                ],
            ),
            (
                "u64 past i64::MAX",
                &[
                    0xa1, 0x61, 0x76, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                ],
            ),
            (
                "large negative",
                &[
                    0xa1, 0x61, 0x76, 0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
                ],
            ),
            ("null", &[0xa1, 0x61, 0x76, 0xf6]),
            ("true", &[0xa1, 0x61, 0x76, 0xf5]),
            ("empty bstr", &[0xa1, 0x61, 0x76, 0x40]),
            ("nested empty map", &[0xa1, 0x61, 0x76, 0xa0]),
            // Mixed-major-type keys in ECF order (length first, then
            // lexicographic): `h'00'` encodes as `41 00`, `"v"` as `61 76`.
            (
                "mixed-major keys, in order",
                &[0xa2, 0x41, 0x00, 0x02, 0x61, 0x76, 0x01],
            ),
        ];

        for (label, bytes) in admissible {
            require_canonical_ecf(bytes)
                .unwrap_or_else(|e| panic!("{label}: fixture must be admissible — got {e:?}"));
            let value: ciborium::Value = ciborium::de::from_reader(&bytes[..])
                .unwrap_or_else(|e| panic!("{label}: admissible bytes must decode — {e}"));
            let re = entity_ecf::to_ecf(&value);
            assert_eq!(
                re.as_slice(),
                *bytes,
                "{label}: an admissible frame MUST be a fixed point of `to_ecf`. If this \
                 row is failing, a decode+re-encode can now rewrite admissible entity \
                 `data` — byte infidelity is a LIVE defect again, and `core/tree`'s \
                 §5.4 fidelity row needs a teeth-bearing fixture restored (see \
                 `canonical_fidelity_entity`, which documents why its class is empty)."
            );
        }
    }

    /// ⭐ **The no-false-positive gate.** Anything `entity_ecf` / `encode_envelope`
    /// writes MUST pass admission — otherwise this check refuses our own peers
    /// and the first symptom is a cohort-wide outage, not a test failure.
    ///
    /// This is the control go added after its receive-boundary check caught one
    /// of go's *own* test frames (`peerwiring`, built with `cbor.Marshal` and
    /// unsorted keys). The gate has to be over the **encoder's output**, not
    /// over hand-written fixtures, or it only proves the fixtures are canonical.
    #[test]
    fn a_frame_our_own_encoder_produced_is_always_canonical() {
        use entity_ecf::{array, bytes, integer, text, Value};

        let payloads: Vec<Value> = vec![
            text("plain"),
            integer(0),
            integer(-1),
            integer(1_000_000),
            Value::Float(1.5),
            Value::Float(0.0),
            Value::Float(f64::INFINITY),
            // A float64 that narrows to neither f32 nor f16 — the arm that
            // must stay 9 bytes wide.
            Value::Float(std::f64::consts::PI),
            Value::Bool(true),
            Value::Null,
            bytes(vec![0u8; 5]),
            array(vec![text("a"), integer(2), Value::Float(-0.0)]),
            // Mixed-major-type keys — the length-first/bytewise discriminator,
            // this time through the encoder rather than by hand. Built as a
            // raw `Value::Map` because `map_from_iter` only takes text keys,
            // and a text-only map cannot discriminate the two orderings.
            Value::Map(vec![
                (text("a"), integer(1)),
                (bytes(vec![0u8; 5]), integer(2)),
                (text("zz"), array(vec![integer(7)])),
            ]),
        ];

        for (i, payload) in payloads.iter().enumerate() {
            let data = entity_ecf::to_ecf(payload);
            // The data field on its own.
            assert!(
                require_canonical_ecf(&data).is_ok(),
                "payload {i}: our own ECF encoder emitted bytes our own admission \
                 check refuses: {:?}",
                require_canonical_ecf(&data)
            );
            // And the whole frame that carries it.
            let entity = Entity::new("test/payload", data).unwrap();
            let frame = encode_envelope(&Envelope::new(entity));
            assert!(
                require_canonical_ecf(&frame).is_ok(),
                "payload {i}: encode_envelope emitted a frame admission refuses: {:?}",
                require_canonical_ecf(&frame)
            );
        }
    }

    /// The recursion bound is a **liveness** control: these bytes are walked
    /// before admission, so an unbounded walk is a pre-auth remote crash on a
    /// frame that costs the attacker one byte per level.
    #[test]
    fn pathological_nesting_is_refused_rather_than_overflowing_the_stack() {
        // 20 000 nested single-element arrays — `81 81 81 …`, ~20 KB on the
        // wire. ⭐ **This is `entity-core-py`'s measured input, taken verbatim**
        // (`ROUTING-2026-10-02-a` §4.1): at that depth their recursive-descent
        // walker raised `RecursionError`, which was not one of its own
        // exception types, so it propagated past the §4.11 refusal path and
        // killed the connection with **no coded frame** — a remote DoS
        // introduced by the fix for a different remote DoS. Our walk is
        // recursive too; `MAX_DEPTH` is what makes the same input a coded
        // refusal at ~129 stack frames instead of a crash.
        let mut deep = vec![0x81u8; 20_000];
        deep.push(0x01);
        match require_canonical_ecf(&deep) {
            Err(WireError::CborDecode(msg)) => {
                assert!(
                    msg.contains("nesting"),
                    "expected the depth bound, got {msg}"
                )
            }
            other => panic!("deep nesting must be refused, not walked: {other:?}"),
        }
    }
}
