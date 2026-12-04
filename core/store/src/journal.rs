//! The OPFS journals' record format and their replay, over any byte source.
//!
//! [`opfs`](crate::opfs) owns the files; this owns what is in them. It is
//! separate so the replay — the code that decides what of a journal survives a
//! boot — runs natively under `make test`, over a byte buffer, as well as in a
//! browser over a sync access handle.
//!
//! # Record framing (unchanged; every build reads it)
//!
//! Each record is `[version:u8] [length:u32 BE] [payload]`. Version 1 is an
//! entity put (`entities.log`) or a location op (`locations.log`); version 2 an
//! entity remove. **No build writes version 0**, so a frame that reads as
//! version 0 is not a record — what a zero-filled extent of a file reads as.
//!
//! # What a replay keeps — `B-153` H1
//!
//! There is no per-record checksum, so a replay cannot tell a damaged record by
//! looking at it. It used to treat every frame it could not read as a torn tail
//! and truncate the file there, which deleted every valid record after one
//! damaged length. Now:
//!
//! - **A torn tail is only a frame that runs off the end of the file** — fewer
//!   than five header bytes left, or a payload past EOF — **or zeros to the
//!   end**, **or a whole last record that does not validate** (the file grew
//!   before the body landed), and only when no valid record follows it. That is
//!   what a crash mid-append leaves, and it is truncated. ⛔ A last record that
//!   fails its check must not be KEPT: the next append makes it a non-last
//!   record, believed on its boundary without a hash (W-B1).
//! - **Anything else is damage**, and the replay **resyncs**: it scans forward a
//!   byte at a time for the next offset where a record parses AND validates,
//!   and carries on from there. Nothing is truncated, so the damaged bytes stay
//!   in the file and the next boot steps over them again. Damage with no valid
//!   record after it is kept too; a later append lands after it and the next
//!   boot's resync finds that.
//! - **Content addressing is the validator** for `entities.log`: a put validates
//!   when its body hashes to the hash it is stored under (read through the
//!   bounded window, never whole), a remove when it names a held hash.
//!   `locations.log` has no hash over its records, so one validates
//!   structurally: its payload is exactly the length its fields say, its path is
//!   text, and the frame after it is a frame (or the end of the file).
//! - **A body is hashed only when something is already wrong**: during a resync,
//!   or for a record whose length does not land on a frame — and always for the
//!   last whole record, at the end of the file or before a torn tail. A clean
//!   boot hashes that one record and reads no other large body.
//!
//! What it found is counted ([`JournalDamage`]) and logged as damage, never as a
//! torn tail.

use std::collections::HashMap;

use entity_entity::Entity;
use entity_hash::{ContentHasher, Hash};

use crate::{ContentStore, Header, LocationIndex, MemoryContentStore, MemoryLocationIndex};

/// The put record (entities) and the location op record (locations). Bumped on
/// a payload schema change; older records replay against their version.
pub(crate) const RECORD_VERSION: u8 = 1;

/// `entities.log` remove record: `[hash: wire form]`. Only this build and later
/// write or read it; an older build skips it (unknown version), which is the
/// only rollback-safe choice, since version 1 is the put every build reads.
pub(crate) const RECORD_VERSION_ENTITY_REMOVE: u8 = 2;

/// The replay's read window. Boot holds this plus the small bodies.
pub(crate) const REPLAY_WINDOW: usize = 1024 * 1024;

/// Location op codes.
pub(crate) const LOC_OP_SET: u8 = 0;
pub(crate) const LOC_OP_REMOVE: u8 = 1;

/// The largest payload a record may carry. Replay refuses a frame that claims
/// more (a corrupted length prefix reads as anything up to 4 GiB), so **a writer
/// must refuse to write one** ([`frame_record`]): a record replay rejects is a
/// record that is lost at the next boot. 256 MiB, well above any single entity a
/// path produces today (chunks are at most 2 MiB).
pub(crate) const MAX_RECORD_LEN: u32 = 256 * 1024 * 1024;

const FRAME_HEADER: u64 = 5;

#[derive(Debug, thiserror::Error)]
pub(crate) enum JournalError {
    #[error("journal I/O: {0}")]
    Io(String),
    #[error("journal decode: {0}")]
    Decode(String),
    #[error("a {len}-byte record is over the journal's {MAX_RECORD_LEN}-byte record limit")]
    TooLarge { len: usize },
}

/// What a journal is read through: a sync access handle in a browser, a buffer
/// in a test.
pub(crate) trait JournalSource {
    fn source_size(&self) -> u64;
    /// Fill `buf` from `at`, or fail: a short read is an error.
    fn read_at(&self, at: u64, buf: &mut [u8]) -> Result<(), JournalError>;
}

impl JournalSource for [u8] {
    fn source_size(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&self, at: u64, buf: &mut [u8]) -> Result<(), JournalError> {
        let start = at as usize;
        let src = start
            .checked_add(buf.len())
            .and_then(|end| self.get(start..end))
            .ok_or_else(|| JournalError::Io(format!("short read at {at}")))?;
        buf.copy_from_slice(src);
        Ok(())
    }
}

/// What a replay found wrong with a journal, and what it did. All zero for a
/// clean journal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JournalDamage {
    /// Damaged extents the replay stepped over — each one a resync to the next
    /// valid record, or damage running to the end of the file. **Should be 0;
    /// anything else is a damaged journal**, and the bytes are still in it.
    pub damaged_regions: u64,
    /// Bytes in those extents, which replay read no record from.
    pub damaged_bytes: u64,
    /// Of those, the bytes at the end of the file with no valid record after
    /// them: kept, not truncated (a later append is found past them).
    pub damaged_tail_bytes: u64,
    /// A torn final record (or zero fill to the end), truncated. What a crash
    /// mid-append leaves; not damage.
    pub torn_tail_bytes: u64,
    /// Records whose frame was sound and whose payload did not decode, skipped
    /// by their own length.
    pub undecodable_records: u64,
    /// Small put records whose body does not hash to their key (W-B6): not
    /// held, so a fetch of the true bytes is not deduplicated away. Each replay
    /// hashes every small body it reads, as the IndexedDB store's boot does.
    /// **Should be 0.**
    pub bodies_not_matching: u64,
}

/// How a replay ended.
pub(crate) struct ReplayEnd {
    /// Truncate the file here: a torn tail starts at this offset. `None` keeps
    /// the file as it is.
    pub truncate_to: Option<u64>,
    pub damage: JournalDamage,
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

/// Wrap a payload: `[version][length: u32 BE][payload]`. ⛔ **Refuses a payload
/// over [`MAX_RECORD_LEN`]** (`B-153` H2): replay rejects such a frame, so writing
/// one lost it — and, before replay could resync, everything after it — at the
/// next boot. The length is never cast down silently.
pub(crate) fn frame_record(version: u8, payload: &[u8]) -> Result<Vec<u8>, JournalError> {
    let len = checked_record_len(payload.len())?;
    let mut out = Vec::with_capacity(FRAME_HEADER as usize + payload.len());
    out.push(version);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn checked_record_len(len: usize) -> Result<u32, JournalError> {
    match u32::try_from(len) {
        Ok(l) if l <= MAX_RECORD_LEN => Ok(l),
        _ => Err(JournalError::TooLarge { len }),
    }
}

fn checked_u16(len: usize, what: &str) -> Result<u16, JournalError> {
    u16::try_from(len)
        .map_err(|_| JournalError::Decode(format!("{what} of {len} bytes does not fit a u16")))
}

/// An `entities.log` put record. The size is checked before the payload is
/// built, so a refused entity is never copied.
pub(crate) fn encode_entity_record(hash: &Hash, entity: &Entity) -> Result<Vec<u8>, JournalError> {
    let hash_bytes = hash.to_bytes();
    let type_bytes = entity.entity_type.as_bytes();
    let payload_len = hash_bytes.len() + 2 + type_bytes.len() + entity.data.len();
    let len = checked_record_len(payload_len)?;
    let type_len = checked_u16(type_bytes.len(), "entity_type")?;
    let mut out = Vec::with_capacity(FRAME_HEADER as usize + payload_len);
    out.push(RECORD_VERSION);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&hash_bytes);
    out.extend_from_slice(&type_len.to_be_bytes());
    out.extend_from_slice(type_bytes);
    out.extend_from_slice(&entity.data);
    Ok(out)
}

pub(crate) fn encode_entity_remove(hash: &Hash) -> Vec<u8> {
    frame_record(RECORD_VERSION_ENTITY_REMOVE, &hash.to_bytes())
        .expect("a hash is far under the record limit")
}

pub(crate) fn encode_location_set(path: &str, hash: &Hash) -> Result<Vec<u8>, JournalError> {
    let path_bytes = path.as_bytes();
    let hash_bytes = hash.to_bytes();
    let mut payload = Vec::with_capacity(1 + 2 + path_bytes.len() + hash_bytes.len());
    payload.push(LOC_OP_SET);
    payload.extend_from_slice(&checked_u16(path_bytes.len(), "path")?.to_be_bytes());
    payload.extend_from_slice(path_bytes);
    payload.extend_from_slice(&hash_bytes);
    frame_record(RECORD_VERSION, &payload)
}

pub(crate) fn encode_location_remove(path: &str) -> Result<Vec<u8>, JournalError> {
    let path_bytes = path.as_bytes();
    let mut payload = Vec::with_capacity(1 + 2 + path_bytes.len());
    payload.push(LOC_OP_REMOVE);
    payload.extend_from_slice(&checked_u16(path_bytes.len(), "path")?.to_be_bytes());
    payload.extend_from_slice(path_bytes);
    frame_record(RECORD_VERSION, &payload)
}

/// Wire length of the hash at the head of `payload`, read from its own leading
/// format byte.
///
/// **Never assume a width** (`SPECIFICATION-FORMAT` §8.4.5): the writer emits
/// `Hash::to_bytes`, which is 33 bytes under ECFv1-SHA-256 (`0x00`) and 49
/// under ECFv1-SHA-384 (`0x01`). A fixed 33 here framed every subsequent field
/// from the wrong offset the moment a peer's home format was not SHA-256 — a
/// write-shape/read-shape asymmetry inside one file, silent while one algorithm
/// ships. Single-byte format codes only, as everywhere else in this tree: no
/// multi-byte LEB128 code is allocated (v7.67 §5.4).
fn head_hash_len(payload: &[u8]) -> Result<usize, JournalError> {
    let code = *payload
        .first()
        .ok_or_else(|| JournalError::Decode("payload carries no hash".into()))?;
    entity_hash::digest_len_for_format(code)
        .map(|digest| 1 + digest)
        .ok_or_else(|| JournalError::Decode(format!("unsupported content_hash_format {code:#04x}")))
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// Reads of a journal through one reused buffer of at least [`REPLAY_WINDOW`]
/// bytes. A request outside the buffer refills it from the requested offset, so
/// skipping a large body costs nothing.
pub(crate) struct ChunkReader<'a, S: JournalSource + ?Sized> {
    source: &'a S,
    size: u64,
    buf: Vec<u8>,
    start: u64,
}

impl<'a, S: JournalSource + ?Sized> ChunkReader<'a, S> {
    pub(crate) fn new(source: &'a S) -> Self {
        Self {
            size: source.source_size(),
            source,
            buf: Vec::new(),
            start: 0,
        }
    }

    /// `len` bytes at `at`.
    pub(crate) fn bytes(&mut self, at: u64, len: usize) -> Result<&[u8], JournalError> {
        let end = at + len as u64;
        if end > self.size {
            return Err(JournalError::Decode(
                "read past the end of the journal".into(),
            ));
        }
        if at < self.start || end > self.start + self.buf.len() as u64 {
            let available = (self.size - at) as usize;
            let want = len.max(REPLAY_WINDOW).min(available);
            self.buf.resize(want, 0);
            self.source.read_at(at, &mut self.buf)?;
            self.start = at;
        }
        let off = (at - self.start) as usize;
        Ok(&self.buf[off..off + len])
    }

    fn byte(&mut self, at: u64) -> Result<u8, JournalError> {
        Ok(self.bytes(at, 1)?[0])
    }
}

enum Frame {
    /// A header that frames a payload inside the file.
    Ok { version: u8, len: u64 },
    /// A header that runs off the end: fewer than five bytes left, or a payload
    /// past EOF. What a crash mid-append leaves — if nothing valid follows.
    Torn,
    /// Not a frame any build writes: version 0, or a length over the limit.
    Invalid(&'static str),
}

fn frame_at<S: JournalSource + ?Sized>(
    r: &mut ChunkReader<'_, S>,
    at: u64,
) -> Result<Frame, JournalError> {
    let size = r.size;
    if size - at < FRAME_HEADER {
        return Ok(Frame::Torn);
    }
    let h = r.bytes(at, FRAME_HEADER as usize)?;
    let (version, len) = (h[0], u32::from_be_bytes([h[1], h[2], h[3], h[4]]));
    if version == 0 {
        return Ok(Frame::Invalid("version 0, which no build writes"));
    }
    if len > MAX_RECORD_LEN {
        return Ok(Frame::Invalid("length over the record limit"));
    }
    if at + FRAME_HEADER + len as u64 > size {
        return Ok(Frame::Torn);
    }
    Ok(Frame::Ok {
        version,
        len: len as u64,
    })
}

/// Does a record end on a boundary that looks like one: the end of the file, or
/// the header of a record of a version this journal writes (a torn one included
/// — that is the tail's business)? An unknown version here is not believed
/// without a check: a damaged length lands on arbitrary bytes far more often than
/// a newer build's record follows one of ours.
fn plausible_boundary<S: JournalSource + ?Sized, K: Kind>(
    r: &mut ChunkReader<'_, S>,
    at: u64,
) -> Result<bool, JournalError> {
    if at == r.size {
        return Ok(true);
    }
    if r.size - at < FRAME_HEADER {
        return Ok(true);
    }
    Ok(match frame_at(r, at)? {
        Frame::Ok { version, .. } => K::knows(version),
        Frame::Torn => K::knows(r.byte(at)?),
        Frame::Invalid(_) => false,
    })
}

/// Is a record ending at `end` the last whole one: at the end of the file, or
/// followed only by a torn tail (too few bytes for a header, or a frame that runs
/// off the end)?
fn last_whole<S: JournalSource + ?Sized>(
    r: &mut ChunkReader<'_, S>,
    end: u64,
) -> Result<bool, JournalError> {
    if end == r.size || r.size - end < FRAME_HEADER {
        return Ok(true);
    }
    Ok(matches!(frame_at(r, end)?, Frame::Torn))
}

/// One kind of journal: what its records mean, and how to tell a real one.
trait Kind {
    const FILE: &'static str;
    /// A decoded record, not yet applied.
    type Record;
    /// Read and decode the record, changing nothing. `Err(Decode)` is a record
    /// that did not decode. Read before the boundary is checked, so a large
    /// record's header is read from the window its frame was read through.
    fn decode<S: JournalSource + ?Sized>(
        &mut self,
        r: &mut ChunkReader<'_, S>,
        version: u8,
        payload_start: u64,
        len: u64,
    ) -> Result<Self::Record, JournalError>;
    fn commit(&mut self, record: Self::Record);
    /// Is the frame at `at` (already `Frame::Ok`) a real record of this journal?
    /// Run only when something is wrong; may read the whole record, in windows.
    /// `resync`: the offset was found by scanning, not reached by following
    /// frames, so nothing vouches for where it starts either.
    fn validates<S: JournalSource + ?Sized>(
        &mut self,
        r: &mut ChunkReader<'_, S>,
        at: u64,
        version: u8,
        len: u64,
        resync: bool,
    ) -> Result<bool, JournalError>;
    /// A version this journal knows (and so can validate).
    fn knows(version: u8) -> bool;
}

/// Walk a journal: apply every record, step over damage, find the torn tail.
fn replay<S: JournalSource + ?Sized, K: Kind>(
    source: &S,
    kind: &mut K,
) -> Result<ReplayEnd, JournalError> {
    let mut r = ChunkReader::new(source);
    let size = r.size;
    let mut damage = JournalDamage::default();
    let mut cursor = 0u64;
    while cursor < size {
        let frame = frame_at(&mut r, cursor)?;
        let (torn, why) = match frame {
            Frame::Ok { version, len } => {
                let end = cursor + FRAME_HEADER + len;
                let decoded = match kind.decode(&mut r, version, cursor + FRAME_HEADER, len) {
                    Err(JournalError::Decode(e)) => Err(e),
                    Err(e) => return Err(e),
                    Ok(record) => Ok(record),
                };
                // A sound record ends where the next one starts. One that does
                // not is checked before it is believed: its length may be the
                // damaged byte, and then its "body" is the records after it.
                let boundary = plausible_boundary::<S, K>(&mut r, end)?;
                // ⛔ The LAST record is where a crash lands: its header can be on
                // disk with its body only partly written, and it ends on the
                // file's end, so the boundary vouches for nothing. It is always
                // validated (one record's hash per boot, read in windows). So is
                // the record before a TORN tail — the last whole one: a torn
                // frame after it is not a record that vouches for its length.
                let at_tail = last_whole::<S>(&mut r, end)?;
                let believed = (boundary && !at_tail)
                    || (K::knows(version)
                        && decoded.is_ok()
                        && kind.validates(&mut r, cursor, version, len, false)?);
                match decoded {
                    Ok(record) if believed => {
                        kind.commit(record);
                        cursor = end;
                        continue;
                    }
                    Err(e) if boundary => {
                        tracing::warn!(file = K::FILE, at = cursor, error = %e, "journal record did not decode, skipping it");
                        damage.undecodable_records += 1;
                        cursor = end;
                        continue;
                    }
                    Err(_) => (
                        false,
                        "a record that does not decode, and does not end on a frame",
                    ),
                    // ⛔ A whole LAST record that does not validate is what a
                    // crash leaves when the file grew before the body landed:
                    // it is torn, and truncated if nothing valid follows. Kept,
                    // the next append would land after it and make it a
                    // non-last record — believed on its boundary, unhashed,
                    // serving wrong bytes under a real hash. A version this
                    // journal does not know is a newer build's, never torn.
                    Ok(_) if at_tail && K::knows(version) => {
                        (true, "a last record that does not validate")
                    }
                    Ok(_) => (
                        false,
                        "a record that does not end on a frame, and does not validate",
                    ),
                }
            }
            Frame::Torn => (true, "a frame that runs past the end of the file"),
            Frame::Invalid(why) => (false, why),
        };
        // Something at `cursor` is not a record: look for the next one that is.
        let (found, zeros) = resync(&mut r, kind, cursor)?;
        match found {
            Some(next) => {
                tracing::error!(
                    file = K::FILE,
                    at = cursor,
                    skipped = next - cursor,
                    found = why,
                    "journal DAMAGED: stepped over bytes that are not a record, to the next valid \
                     record — nothing truncated, the damaged bytes are still in the file"
                );
                damage.damaged_regions += 1;
                damage.damaged_bytes += next - cursor;
                cursor = next;
            }
            None if torn || zeros => {
                tracing::warn!(
                    file = K::FILE,
                    at = cursor,
                    bytes = size - cursor,
                    "journal torn at its tail (an incomplete last record), truncating it"
                );
                damage.torn_tail_bytes = size - cursor;
                return Ok(ReplayEnd {
                    truncate_to: Some(cursor),
                    damage,
                });
            }
            None => {
                tracing::error!(
                    file = K::FILE,
                    at = cursor,
                    bytes = size - cursor,
                    found = why,
                    "journal DAMAGED to its end: no valid record after the damage — KEPT, not \
                     truncated; later records are found past it"
                );
                damage.damaged_regions += 1;
                damage.damaged_bytes += size - cursor;
                damage.damaged_tail_bytes = size - cursor;
                return Ok(ReplayEnd {
                    truncate_to: None,
                    damage,
                });
            }
        }
    }
    Ok(ReplayEnd {
        truncate_to: None,
        damage,
    })
}

/// Scan forward from `bad + 1` for the first offset holding a record that
/// validates. Also says whether every byte from `bad` to the end is zero.
fn resync<S: JournalSource + ?Sized, K: Kind>(
    r: &mut ChunkReader<'_, S>,
    kind: &mut K,
    bad: u64,
) -> Result<(Option<u64>, bool), JournalError> {
    let size = r.size;
    let mut zeros = r.byte(bad)? == 0;
    let mut p = bad + 1;
    while p < size {
        let b = r.byte(p)?;
        if b != 0 {
            zeros = false;
            if K::knows(b) {
                if let Frame::Ok { version, len } = frame_at(r, p)? {
                    if kind.validates(r, p, version, len, true)? {
                        return Ok((Some(p), false));
                    }
                }
            }
        }
        p += 1;
    }
    Ok((None, zeros))
}

// ---------------------------------------------------------------------------
// entities.log
// ---------------------------------------------------------------------------

/// Where a large body sits in `entities.log`, and what it is. The body itself
/// is not in memory; `get` reads it from `at`.
pub(crate) struct LargeEntry {
    pub header: Header,
    /// File offset of the body's first byte.
    pub at: u64,
}

/// What `entities.log` replays into.
pub(crate) struct EntityMirror<'a> {
    pub small: &'a MemoryContentStore,
    pub large: &'a mut HashMap<Hash, LargeEntry>,
    pub resident_bytes: &'a mut u64,
    pub large_body_bytes: usize,
    /// Small bodies replay read that do not hash to their key: not held.
    pub bodies_not_matching: u64,
}

/// A put record's fixed fields.
struct PutHead {
    hash: Hash,
    entity_type: String,
    /// Offset of the body within the payload.
    body_offset: u64,
}

fn read_put_head<S: JournalSource + ?Sized>(
    r: &mut ChunkReader<'_, S>,
    payload_start: u64,
    len: u64,
) -> Result<PutHead, JournalError> {
    // The hash's width follows its own format byte (§8.4.5).
    let first = r.bytes(payload_start, (len as usize).min(1))?;
    let hash_len = head_hash_len(first)?;
    if len < (hash_len + 2) as u64 {
        return Err(JournalError::Decode("entity payload too short".into()));
    }
    let head = r.bytes(payload_start, hash_len + 2)?;
    let hash = Hash::from_bytes(&head[..hash_len])
        .map_err(|e| JournalError::Decode(format!("hash: {e}")))?;
    let type_len = u16::from_be_bytes([head[hash_len], head[hash_len + 1]]) as usize;
    let body_offset = (hash_len + 2 + type_len) as u64;
    if body_offset > len {
        return Err(JournalError::Decode("entity_type truncated".into()));
    }
    let type_bytes = r.bytes(payload_start + (hash_len + 2) as u64, type_len)?;
    let entity_type = std::str::from_utf8(type_bytes)
        .map_err(|e| JournalError::Decode(format!("entity_type utf-8: {e}")))?
        .to_string();
    Ok(PutHead {
        hash,
        entity_type,
        body_offset,
    })
}

fn decode_entity_remove(payload: &[u8]) -> Result<Hash, JournalError> {
    let hash_len = head_hash_len(payload)?;
    if payload.len() != hash_len {
        return Err(JournalError::Decode(
            "entity remove record: wrong length".into(),
        ));
    }
    Hash::from_bytes(payload).map_err(|e| JournalError::Decode(format!("hash: {e}")))
}

/// Does `data`, as an entity of `entity_type`, hash to `hash`?
pub(crate) fn hashes_to(entity_type: &str, data: &[u8], hash: &Hash) -> bool {
    let Ok(mut hasher) = ContentHasher::new(entity_type, hash.algorithm) else {
        return false;
    };
    hasher.update(data);
    hasher.finish() == *hash
}

/// A decoded `entities.log` record.
pub(crate) enum EntityRecord {
    Small(Entity),
    Large(Hash, LargeEntry),
    Remove(Hash),
    /// A small body that does not hash to its key: not held (W-B6).
    NotItsHash(Hash),
    /// A held hash again, or a version this build does not know.
    Skip,
}

impl EntityMirror<'_> {
    fn holds(&self, hash: &Hash) -> bool {
        self.small.has(hash) || self.large.contains_key(hash)
    }

    /// One put record. The prefix (hash, type) is always read; the body only
    /// if it is small. ⛔ Never reads a large body.
    fn decode_put<S: JournalSource + ?Sized>(
        &self,
        r: &mut ChunkReader<'_, S>,
        payload_start: u64,
        len: u64,
    ) -> Result<EntityRecord, JournalError> {
        let head = read_put_head(r, payload_start, len)?;
        let data_len = len - head.body_offset;
        let large = data_len as usize > self.large_body_bytes;
        // ⛔ A later put of a held LARGE hash replaces it (W-B6). A store only
        // writes a held hash again once the copy it held was quarantined (its
        // bytes did not re-hash on a read) or removed, so the later record is
        // the repair; keeping the first served the damaged copy again at every
        // boot, and a repair could never stick.
        if self.holds(&head.hash) && !(large && self.large.contains_key(&head.hash)) {
            return Ok(EntityRecord::Skip);
        }
        if large {
            return Ok(EntityRecord::Large(
                head.hash,
                LargeEntry {
                    header: Header {
                        entity_type: head.entity_type,
                        size: data_len,
                    },
                    at: payload_start + head.body_offset,
                },
            ));
        }
        let data = r
            .bytes(payload_start + head.body_offset, data_len as usize)?
            .to_vec();
        if !hashes_to(&head.entity_type, &data, &head.hash) {
            return Ok(EntityRecord::NotItsHash(head.hash));
        }
        Ok(EntityRecord::Small(Entity {
            entity_type: head.entity_type,
            data,
            content_hash: head.hash,
        }))
    }
}

impl Kind for EntityMirror<'_> {
    const FILE: &'static str = "entities.log";
    type Record = EntityRecord;

    fn knows(version: u8) -> bool {
        version == RECORD_VERSION || version == RECORD_VERSION_ENTITY_REMOVE
    }

    fn decode<S: JournalSource + ?Sized>(
        &mut self,
        r: &mut ChunkReader<'_, S>,
        version: u8,
        payload_start: u64,
        len: u64,
    ) -> Result<EntityRecord, JournalError> {
        match version {
            RECORD_VERSION => self.decode_put(r, payload_start, len),
            RECORD_VERSION_ENTITY_REMOVE => Ok(EntityRecord::Remove(decode_entity_remove(
                r.bytes(payload_start, len as usize)?,
            )?)),
            _ => {
                // Unknown version — skip (forward-compat).
                tracing::warn!(version, "entities.log unknown record version, skipping");
                Ok(EntityRecord::Skip)
            }
        }
    }

    fn commit(&mut self, record: EntityRecord) {
        match record {
            EntityRecord::Small(entity) => {
                *self.resident_bytes += entity.data.len() as u64;
                let _ = self.small.put(entity);
            }
            EntityRecord::Large(hash, entry) => {
                self.large.insert(hash, entry);
            }
            EntityRecord::Remove(hash) => {
                if let Some(h) = self.small.header(&hash) {
                    self.small.remove(&hash);
                    *self.resident_bytes -= h.size;
                } else {
                    self.large.remove(&hash);
                }
            }
            EntityRecord::NotItsHash(hash) => {
                self.bodies_not_matching += 1;
                tracing::error!(hash = %hash, "entities.log: a small body does not hash to its key — not held");
            }
            EntityRecord::Skip => {}
        }
    }

    /// A put whose body hashes to its hash (read in windows, never whole); a
    /// remove of a held hash.
    fn validates<S: JournalSource + ?Sized>(
        &mut self,
        r: &mut ChunkReader<'_, S>,
        at: u64,
        version: u8,
        len: u64,
        _resync: bool,
    ) -> Result<bool, JournalError> {
        let payload_start = at + FRAME_HEADER;
        match version {
            RECORD_VERSION => {
                let head = match read_put_head(r, payload_start, len) {
                    Ok(h) => h,
                    Err(JournalError::Decode(_)) => return Ok(false),
                    Err(e) => return Err(e),
                };
                let Ok(mut hasher) = ContentHasher::new(&head.entity_type, head.hash.algorithm)
                else {
                    return Ok(false);
                };
                let mut pos = payload_start + head.body_offset;
                let end = payload_start + len;
                while pos < end {
                    let n = ((end - pos) as usize).min(REPLAY_WINDOW);
                    hasher.update(r.bytes(pos, n)?);
                    pos += n as u64;
                }
                Ok(hasher.finish() == head.hash)
            }
            RECORD_VERSION_ENTITY_REMOVE => {
                let hash = match decode_entity_remove(r.bytes(payload_start, len as usize)?) {
                    Ok(h) => h,
                    Err(_) => return Ok(false),
                };
                Ok(self.holds(&hash))
            }
            _ => Ok(false),
        }
    }
}

/// Walk `entities.log`, building the small-body mirror and the large-body
/// index. The caller truncates to [`ReplayEnd::truncate_to`] when it is set.
///
/// ⛔ **Never reads a large body** on a clean journal: the file is read through
/// a bounded window ([`ChunkReader`]); a large record's header is read and its
/// body skipped, so what a boot holds is the small bodies plus one window,
/// whatever the journal's size (`B-153`). A body is hashed — in windows — only
/// to validate a record when the journal is damaged.
///
/// Record versions: 1 = entity put, 2 = entity remove. A build from before
/// remove records skips version 2 as an unknown version, so a rollback reads a
/// removed entity as held — what every remove meant before.
pub(crate) fn replay_entities<S: JournalSource + ?Sized>(
    source: &S,
    mirror: &mut EntityMirror<'_>,
) -> Result<ReplayEnd, JournalError> {
    let mut end = replay(source, mirror)?;
    end.damage.bodies_not_matching = mirror.bodies_not_matching;
    Ok(end)
}

// ---------------------------------------------------------------------------
// locations.log
// ---------------------------------------------------------------------------

struct LocationMirror<'a> {
    memory: &'a MemoryLocationIndex,
}

enum LocationOp {
    Set(String, Hash),
    Remove(String),
}

fn decode_location(payload: &[u8]) -> Result<LocationOp, JournalError> {
    if payload.len() < 3 {
        return Err(JournalError::Decode("location payload truncated".into()));
    }
    let op = payload[0];
    let path_len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
    let path_end = 3 + path_len;
    if path_end > payload.len() {
        return Err(JournalError::Decode("location path truncated".into()));
    }
    let path = std::str::from_utf8(&payload[3..path_end])
        .map_err(|e| JournalError::Decode(format!("path utf-8: {e}")))?
        .to_string();
    match op {
        LOC_OP_SET => {
            // Width follows the hash's own format byte, never a constant (§8.4.5).
            let hash_end = path_end + head_hash_len(&payload[path_end..])?;
            if hash_end > payload.len() {
                return Err(JournalError::Decode("location hash truncated".into()));
            }
            let hash = Hash::from_bytes(&payload[path_end..hash_end])
                .map_err(|e| JournalError::Decode(format!("hash: {e}")))?;
            Ok(LocationOp::Set(path, hash))
        }
        LOC_OP_REMOVE => Ok(LocationOp::Remove(path)),
        other => Err(JournalError::Decode(format!(
            "unknown location op: {other}"
        ))),
    }
}

/// The exact length a location record's fields say it has.
fn location_len(op: &LocationOp) -> usize {
    match op {
        LocationOp::Set(path, hash) => 3 + path.len() + hash.to_bytes().len(),
        LocationOp::Remove(path) => 3 + path.len(),
    }
}

// the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
#[allow(clippy::disallowed_methods)]
impl Kind for LocationMirror<'_> {
    const FILE: &'static str = "locations.log";
    /// `None`: a version this build does not know, skipped.
    type Record = Option<LocationOp>;

    fn knows(version: u8) -> bool {
        version == RECORD_VERSION
    }

    fn decode<S: JournalSource + ?Sized>(
        &mut self,
        r: &mut ChunkReader<'_, S>,
        version: u8,
        payload_start: u64,
        len: u64,
    ) -> Result<Option<LocationOp>, JournalError> {
        if version != RECORD_VERSION {
            tracing::warn!(version, "locations.log unknown record version, skipping");
            return Ok(None);
        }
        decode_location(r.bytes(payload_start, len as usize)?).map(Some)
    }

    fn commit(&mut self, record: Option<LocationOp>) {
        match record {
            Some(LocationOp::Set(path, hash)) => self.memory.set(&path, hash),
            Some(LocationOp::Remove(path)) => {
                self.memory.remove(&path);
            }
            None => {}
        }
    }

    /// No hash covers a location record, so it validates structurally: exactly
    /// the length its fields say and a path with no control bytes — and, for an
    /// offset a resync found, a record boundary right after it, since nothing
    /// else vouches for where it starts.
    fn validates<S: JournalSource + ?Sized>(
        &mut self,
        r: &mut ChunkReader<'_, S>,
        at: u64,
        version: u8,
        len: u64,
        resync: bool,
    ) -> Result<bool, JournalError> {
        if version != RECORD_VERSION {
            return Ok(false);
        }
        let op = match decode_location(r.bytes(at + FRAME_HEADER, len as usize)?) {
            Ok(op) => op,
            Err(_) => return Ok(false),
        };
        let path = match &op {
            LocationOp::Set(p, _) | LocationOp::Remove(p) => p,
        };
        if path.is_empty() || path.chars().any(char::is_control) || location_len(&op) as u64 != len
        {
            return Ok(false);
        }
        Ok(!resync || plausible_boundary::<S, Self>(r, at + FRAME_HEADER + len)?)
    }
}

/// Walk `locations.log` into `memory`. The caller truncates to
/// [`ReplayEnd::truncate_to`] when it is set.
pub(crate) fn replay_locations<S: JournalSource + ?Sized>(
    source: &S,
    memory: &MemoryLocationIndex,
) -> Result<ReplayEnd, JournalError> {
    replay(source, &mut LocationMirror { memory })
}

#[cfg(test)]
mod tests {
    // The rows read the replayed index with its synchronous `get`, a storage
    // primitive step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use super::*;

    fn entity(label: &str) -> Entity {
        Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text(label))).unwrap()
    }

    /// A body over `line`.
    fn large(label: &str, len: usize) -> Entity {
        entity(&format!("{label}{}", "x".repeat(len)))
    }

    const LINE: usize = 1024;

    struct Replayed {
        small: MemoryContentStore,
        large: HashMap<Hash, LargeEntry>,
        resident: u64,
        end: ReplayEnd,
    }

    impl Replayed {
        fn holds(&self, e: &Entity) -> bool {
            self.small.has(&e.content_hash) || self.large.contains_key(&e.content_hash)
        }
    }

    fn replay_bytes(bytes: &[u8]) -> Replayed {
        let small = MemoryContentStore::new();
        let mut large = HashMap::new();
        let mut resident = 0u64;
        let end = replay_entities(
            bytes,
            &mut EntityMirror {
                small: &small,
                large: &mut large,
                resident_bytes: &mut resident,
                large_body_bytes: LINE,
                bodies_not_matching: 0,
            },
        )
        .unwrap();
        Replayed {
            small,
            large,
            resident,
            end,
        }
    }

    fn put(e: &Entity) -> Vec<u8> {
        encode_entity_record(&e.content_hash, e).unwrap()
    }

    fn journal(records: &[Vec<u8>]) -> Vec<u8> {
        records.concat()
    }

    #[test]
    fn a_clean_journal_replays_whole_and_truncates_nothing() {
        let (a, b, big) = (entity("a"), entity("b"), large("big", 4 * LINE));
        let bytes = journal(&[
            put(&a),
            put(&big),
            put(&b),
            encode_entity_remove(&a.content_hash),
        ]);
        let r = replay_bytes(&bytes);
        assert!(!r.holds(&a) && r.holds(&b) && r.holds(&big));
        assert_eq!(
            r.resident,
            b.data.len() as u64,
            "the large body is not resident"
        );
        let entry = &r.large[&big.content_hash];
        assert_eq!(entry.header.size, big.data.len() as u64);
        let at = entry.at as usize;
        assert_eq!(
            &bytes[at..at + big.data.len()],
            big.data.as_slice(),
            "its offset is its body"
        );
        assert_eq!(r.end.truncate_to, None);
        assert_eq!(r.end.damage, JournalDamage::default());
    }

    /// ⛔ `B-153` H1: one damaged length mid-file loses that record and nothing
    /// after it. It used to truncate the file at the damaged frame — every valid
    /// record after it gone, logged as a torn tail.
    #[test]
    fn a_damaged_length_mid_file_keeps_every_record_after_it() {
        let (a, b, c, big) = (
            entity("before"),
            entity("damaged"),
            entity("after"),
            large("after-big", 3 * LINE),
        );
        let mut bytes = journal(&[put(&a)]);
        let damaged_at = bytes.len();
        bytes.extend(put(&b));
        bytes.extend(put(&big));
        bytes.extend(put(&c));
        // An absurd length: over the record limit.
        bytes[damaged_at + 1..damaged_at + 5].copy_from_slice(&0xFFFF_FFF0u32.to_be_bytes());
        let r = replay_bytes(&bytes);
        assert!(r.holds(&a));
        assert!(!r.holds(&b), "the damaged record itself cannot be read");
        assert!(r.holds(&big), "a large record after the damage was lost");
        assert!(r.holds(&c), "a record after the damage was lost");
        assert_eq!(r.end.truncate_to, None, "damage mid-file must not truncate");
        assert_eq!(r.end.damage.damaged_regions, 1);
        assert_eq!(r.end.damage.damaged_bytes, put(&b).len() as u64);
        assert_eq!(r.end.damage.torn_tail_bytes, 0);
    }

    /// A damaged length that is in range and runs past EOF reads as a torn
    /// frame: it is damage when a valid record follows it.
    #[test]
    fn a_length_past_the_end_mid_file_is_damage_not_a_torn_tail() {
        let (a, b, c) = (entity("one"), entity("two"), entity("three"));
        let mut bytes = journal(&[put(&a)]);
        let at = bytes.len();
        bytes.extend(put(&b));
        bytes.extend(put(&c));
        bytes[at + 1..at + 5].copy_from_slice(&(10 * 1024 * 1024u32).to_be_bytes());
        let r = replay_bytes(&bytes);
        assert!(r.holds(&a) && r.holds(&c));
        assert_eq!(r.end.truncate_to, None);
        assert_eq!(r.end.damage.damaged_regions, 1);
    }

    /// A damaged length that is in range and lands inside the file: the record
    /// does not end on a frame, so it is validated before it is believed (its
    /// "body" would be the next records), and it fails.
    #[test]
    fn a_length_that_lands_inside_the_file_is_not_believed() {
        let (a, b, c, d) = (entity("w"), entity("x"), entity("y"), entity("z"));
        let mut bytes = journal(&[put(&a)]);
        let at = bytes.len();
        let rb = put(&b);
        let real = u32::from_be_bytes(rb[1..5].try_into().unwrap());
        bytes.extend(rb);
        bytes.extend(put(&c));
        bytes.extend(put(&d));
        bytes[at + 1..at + 5].copy_from_slice(&(real + 7).to_be_bytes());
        let r = replay_bytes(&bytes);
        assert!(r.holds(&a) && r.holds(&c) && r.holds(&d));
        assert!(!r.holds(&b));
        assert!(
            crate::test_suite::ready_now(r.small.load(&b.content_hash))
                .unwrap()
                .is_none(),
            "a record with a wrong length was stored under its hash with the wrong body"
        );
        assert_eq!(r.end.truncate_to, None);
        assert_eq!(r.end.damage.damaged_regions, 1);
    }

    /// What a crash mid-append leaves: an incomplete final record. Truncated.
    #[test]
    fn an_incomplete_final_record_is_a_torn_tail() {
        let (a, b) = (entity("kept"), large("torn", 2 * LINE));
        let good = put(&a);
        let mut torn = put(&b);
        torn.truncate(torn.len() - 100);
        for tail in [torn.clone(), torn[..3].to_vec()] {
            let bytes = journal(&[good.clone(), tail.clone()]);
            let r = replay_bytes(&bytes);
            assert!(r.holds(&a));
            assert!(!r.holds(&b));
            assert_eq!(r.end.truncate_to, Some(good.len() as u64));
            assert_eq!(r.end.damage.torn_tail_bytes, tail.len() as u64);
            assert_eq!(r.end.damage.damaged_regions, 0, "a torn tail is not damage");
        }
    }

    /// Zeros never parse as a record (no build writes version 0): a zero-filled
    /// tail is truncated as a torn tail; a zero run mid-file is stepped over.
    #[test]
    fn zeros_at_the_tail_are_torn_and_zeros_mid_file_are_stepped_over() {
        let (a, b) = (entity("z-a"), entity("z-b"));
        let tail = journal(&[put(&a), vec![0u8; 4096]]);
        let r = replay_bytes(&tail);
        assert!(r.holds(&a));
        assert_eq!(r.end.truncate_to, Some(put(&a).len() as u64));
        assert_eq!(r.end.damage.torn_tail_bytes, 4096);
        assert_eq!(r.end.damage.damaged_regions, 0);

        let mid = journal(&[put(&a), vec![0u8; 4096], put(&b)]);
        let r = replay_bytes(&mid);
        assert!(
            r.holds(&a) && r.holds(&b),
            "a record after a zero run was lost"
        );
        assert_eq!(r.end.truncate_to, None);
        assert_eq!(r.end.damage.damaged_regions, 1);
        assert_eq!(r.end.damage.damaged_bytes, 4096);
    }

    /// Garbage at the end with nothing valid after it is damage, not a torn
    /// tail: kept, and a record appended after it is found at the next replay.
    #[test]
    fn garbage_at_the_tail_is_kept_and_a_later_append_is_found() {
        let (a, b) = (entity("g-a"), entity("g-b"));
        let garbage: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8 | 0x80).collect();
        let bytes = journal(&[put(&a), garbage.clone()]);
        let r = replay_bytes(&bytes);
        assert!(r.holds(&a));
        assert_eq!(r.end.truncate_to, None, "damage is kept, never truncated");
        assert_eq!(r.end.damage.damaged_tail_bytes, garbage.len() as u64);
        let later = journal(&[bytes, put(&b)]);
        let r = replay_bytes(&later);
        assert!(
            r.holds(&a) && r.holds(&b),
            "an append after kept damage was lost"
        );
        assert_eq!(r.end.damage.damaged_regions, 1);
        assert_eq!(r.end.damage.damaged_tail_bytes, 0);
    }

    /// A record that resync lands on is validated by its content hash: a frame
    /// whose body does not hash to its key is not a record.
    #[test]
    fn resync_accepts_only_a_record_whose_body_hashes_to_its_key() {
        let (a, b, c) = (entity("r-a"), entity("r-b"), entity("r-c"));
        let mut forged = put(&b);
        let n = forged.len();
        forged[n - 1] ^= 0x01; // body no longer hashes to its key
        let bytes = journal(&[put(&a), vec![0xEE; 9], forged, put(&c)]);
        let r = replay_bytes(&bytes);
        assert!(r.holds(&a) && r.holds(&c));
        assert!(
            !r.holds(&b),
            "a record whose body is not its hash was believed"
        );
        assert_eq!(r.end.truncate_to, None);
    }

    /// A remove record after damage is found when it names a held hash.
    #[test]
    fn a_remove_after_damage_still_removes() {
        let (a, b) = (entity("rm-a"), entity("rm-b"));
        let bytes = journal(&[
            put(&a),
            put(&b),
            vec![0xEE; 11],
            encode_entity_remove(&a.content_hash),
        ]);
        let r = replay_bytes(&bytes);
        assert!(!r.holds(&a), "a remove after damage was lost");
        assert!(r.holds(&b));
    }

    /// An unknown version (a newer build's record) is skipped by its length when
    /// it ends on a frame, as before; the records after it are kept.
    #[test]
    fn an_unknown_version_is_skipped_by_its_length() {
        let (a, b) = (entity("u-a"), entity("u-b"));
        let bytes = journal(&[put(&a), vec![9, 0, 0, 0, 3, 1, 2, 3], put(&b)]);
        let r = replay_bytes(&bytes);
        assert!(r.holds(&a) && r.holds(&b));
        assert_eq!(r.end.damage, JournalDamage::default());
    }

    /// ⛔ `B-153` H2: a writer refuses a record replay would reject, and never
    /// casts its length down.
    #[test]
    fn a_record_over_the_limit_is_refused_not_framed() {
        let over = vec![0u8; MAX_RECORD_LEN as usize + 1];
        assert!(matches!(
            frame_record(RECORD_VERSION, &over),
            Err(JournalError::TooLarge { .. })
        ));
        assert_eq!(
            checked_record_len(MAX_RECORD_LEN as usize).unwrap(),
            MAX_RECORD_LEN
        );
        assert!(
            checked_record_len(u32::MAX as usize + 5).is_err(),
            "never cast down"
        );
        let e = Entity {
            entity_type: "test/huge".into(),
            data: vec![0u8; MAX_RECORD_LEN as usize],
            content_hash: Hash::zero(),
        };
        assert!(matches!(
            encode_entity_record(&e.content_hash, &e),
            Err(JournalError::TooLarge { .. })
        ));
        assert!(encode_location_set(&"/p".repeat(40_000), &Hash::zero()).is_err());
    }

    /// A clean replay reads no large body: the reader's windows never cover one.
    #[test]
    fn a_clean_replay_never_reads_a_large_body() {
        struct Counting<'a>(&'a [u8], std::cell::Cell<u64>);
        impl JournalSource for Counting<'_> {
            fn source_size(&self) -> u64 {
                self.0.len() as u64
            }
            fn read_at(&self, at: u64, buf: &mut [u8]) -> Result<(), JournalError> {
                self.1.set(self.1.get() + buf.len() as u64);
                self.0.read_at(at, buf)
            }
        }
        let big = large("windowed", 8 * REPLAY_WINDOW);
        let small = entity("small-after");
        let bytes = journal(&[put(&big), put(&small)]);
        let src = Counting(&bytes, std::cell::Cell::new(0));
        let s = MemoryContentStore::new();
        let mut l = HashMap::new();
        let mut res = 0;
        replay_entities(
            &src,
            &mut EntityMirror {
                small: &s,
                large: &mut l,
                resident_bytes: &mut res,
                large_body_bytes: LINE,
                bodies_not_matching: 0,
            },
        )
        .unwrap();
        assert!(s.has(&small.content_hash) && l.contains_key(&big.content_hash));
        assert!(
            src.1.get() <= 2 * REPLAY_WINDOW as u64,
            "replay read {} bytes of a {}-byte journal",
            src.1.get(),
            bytes.len()
        );
    }

    /// A crash after the header and part of the body reached the disk: the
    /// frame is whole (the file was extended) but the body is zeros. The record
    /// must not be believed — it would hold wrong bytes under a real hash.
    #[test]
    fn a_last_record_whose_body_did_not_land_is_not_believed() {
        let good = entity("good-before");
        let victim = entity("the-victim-record-whose-body-never-landed");
        let mut bytes = journal(&[put(&good), put(&victim)]);
        let n = bytes.len();
        // Zero the last record's final 8 bytes (part of its body).
        for b in &mut bytes[n - 8..] {
            *b = 0;
        }
        let s = MemoryContentStore::new();
        let mut l = HashMap::new();
        let mut res = 0;
        replay_entities(
            &bytes[..],
            &mut EntityMirror {
                small: &s,
                large: &mut l,
                resident_bytes: &mut res,
                large_body_bytes: LINE,
                bodies_not_matching: 0,
            },
        )
        .unwrap();
        assert!(s.has(&good.content_hash), "the record before is kept");
        assert!(
            !s.has(&victim.content_hash),
            "a body that did not land is never held under the real hash"
        );
    }

    /// One boot, then the next: replay, cut what the replay says to cut (the
    /// caller's job), append `then`, replay again.
    fn reboot_after_append(bytes: &[u8], then: &[Vec<u8>]) -> (Replayed, Replayed) {
        let first = replay_bytes(bytes);
        let mut file = bytes.to_vec();
        if let Some(at) = first.end.truncate_to {
            file.truncate(at as usize);
        }
        for record in then {
            file.extend_from_slice(record);
        }
        let second = replay_bytes(&file);
        (first, second)
    }

    /// The body `get` would serve for `e` after a replay of `file`.
    fn served(r: &Replayed, file: &[u8], e: &Entity) -> Option<Vec<u8>> {
        if let Some(held) = crate::test_suite::ready_now(r.small.load(&e.content_hash)).unwrap() {
            return Some(held.data);
        }
        r.large.get(&e.content_hash).map(|entry| {
            let at = entry.at as usize;
            file[at..at + entry.header.size as usize].to_vec()
        })
    }

    /// ⛔ W-B1: a last record whose body did not land was kept as damage, and the
    /// next session's append made it a non-last record — believed on its
    /// boundary, unhashed, so the boot after served the zeroed body under the
    /// real hash, and the true re-put replayed as a `Skip` behind it. It is torn
    /// now: cut, and the re-put is what the next boot holds. Small and large.
    #[test]
    fn a_last_record_that_does_not_validate_is_not_believed_after_an_append() {
        for victim in [
            entity("victim-small-body-never-landed"),
            large("victim-large-body-never-landed", 3 * LINE),
        ] {
            let (good, later) = (entity("before-the-crash"), entity("next-session"));
            let mut bytes = journal(&[put(&good), put(&victim)]);
            let n = bytes.len();
            for b in &mut bytes[n - 8..] {
                *b = 0;
            }
            let repair = [put(&victim), put(&later)];
            let (first, second) = reboot_after_append(&bytes, &repair);
            assert_eq!(
                first.end.truncate_to,
                Some(put(&good).len() as u64),
                "a whole last record that does not validate is a torn tail"
            );
            let mut file = bytes[..put(&good).len()].to_vec();
            file.extend(repair.concat());
            assert_eq!(
                served(&second, &file, &victim).as_deref(),
                Some(victim.data.as_slice()),
                "after an append, the boot served bytes that are not the victim's"
            );
            assert!(second.holds(&good) && second.holds(&later));
            assert_eq!(second.end.damage, JournalDamage::default());
        }
    }

    /// ⛔ W-B8: a damaged, SHORTER length that lands inside its own body on a
    /// version byte whose frame runs off the end read as a record followed by a
    /// torn tail, and was believed unhashed — a truncated body under the real
    /// hash. The record before a torn tail is the last whole one: validated.
    #[test]
    fn a_record_before_a_torn_tail_is_validated() {
        let good = entity("before");
        // A frame header inside the body: version 1, a length past the end.
        let victim = entity("victim\u{1}\u{0}\u{10}\u{0}\u{0}rest-of-the-body");
        let mut record = put(&victim);
        let marker = record
            .windows(5)
            .position(|w| w == [1, 0, 0x10, 0, 0])
            .expect("the marker is in the record");
        let short = (marker as u32) - FRAME_HEADER as u32;
        record[1..5].copy_from_slice(&short.to_be_bytes());
        let bytes = journal(&[put(&good), record]);
        let r = replay_bytes(&bytes);
        assert!(r.holds(&good));
        assert!(
            !r.holds(&victim),
            "a truncated body was believed under the real hash"
        );
        assert_eq!(r.end.truncate_to, Some(put(&good).len() as u64));
    }

    // --- locations.log ---

    fn loc_replay(bytes: &[u8]) -> (MemoryLocationIndex, ReplayEnd) {
        let m = MemoryLocationIndex::new();
        let end = replay_locations(bytes, &m).unwrap();
        (m, end)
    }

    #[test]
    fn locations_damage_mid_file_keeps_the_bindings_after_it() {
        let (h1, h2) = (entity("l1").content_hash, entity("l2").content_hash);
        let mut bytes = encode_location_set("/p/a", &h1).unwrap();
        let at = bytes.len();
        bytes.extend(encode_location_set("/p/b", &h2).unwrap());
        bytes.extend(encode_location_set("/p/c", &h2).unwrap());
        bytes.extend(encode_location_remove("/p/a").unwrap());
        bytes[at + 1..at + 5].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        let (m, end) = loc_replay(&bytes);
        assert_eq!(
            m.get("/p/c"),
            Some(h2),
            "a binding after the damage was lost"
        );
        assert_eq!(m.get("/p/a"), None, "a remove after the damage was lost");
        assert_eq!(m.get("/p/b"), None);
        assert_eq!(end.truncate_to, None);
        assert_eq!(end.damage.damaged_regions, 1);
    }

    #[test]
    fn locations_torn_tail_and_zero_tail_are_truncated() {
        let h = entity("lt").content_hash;
        let good = encode_location_set("/p/kept", &h).unwrap();
        let mut torn = encode_location_set("/p/torn", &h).unwrap();
        torn.truncate(torn.len() - 4);
        for tail in [torn, vec![0u8; 64]] {
            let bytes = journal(&[good.clone(), tail]);
            let (m, end) = loc_replay(&bytes);
            assert_eq!(m.get("/p/kept"), Some(h));
            assert_eq!(end.truncate_to, Some(good.len() as u64));
            assert_eq!(end.damage.damaged_regions, 0);
        }
    }
}
