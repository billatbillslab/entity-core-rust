//! DOMAIN-LOCAL-FILES v1.2 §2 — type names, entity construction, and
//! decoding helpers for the local/files domain types.
//!
//! All entities follow the typed-struct field-wire convention: `core/entity`
//! wrapping fields (the `data` carrying the records below) are flat CBOR
//! maps; only `result` / `params` carry the `{type, data, content_hash}`
//! envelope. This matches the Go reference impl and the Rust attestation /
//! identity precedents.

use ciborium::Value;
use entity_ecf::{text, to_ecf, ValueExt};
use entity_entity::Entity;
use entity_hash::Hash;

/// The handler's bare pattern, `local/files` (§3.1). A **name**, not an
/// implementation, so it lives in the vocabulary half and compiles on every
/// target: a wasm32 host addressing `entity://{peer}/local/files` spells it
/// from here rather than as a literal. The handler itself is native-only.
pub const HANDLER_PATTERN: &str = "local/files";

/// v1.5's file record. Since DOMAIN-LOCAL-FILES v1.6 DRAFT 4 §11a L-1 it is
/// the shape of a `read` and `write` **result** only, and this handler never
/// binds it. A replica still reads it, from a peer that has not built L-1.
pub const TYPE_FILE: &str = "local/files/file";
/// The record bound at every path under a mapped prefix (§11a L-1,
/// APP-CONVENTION-FILES F-2). See [`AppFileData`].
pub const TYPE_APP_FILE: &str = "app/files/file";
pub const TYPE_DIRECTORY: &str = "local/files/directory";
pub const TYPE_DIRECTORY_ENTRY: &str = "local/files/directory/entry";
pub const TYPE_DELETED: &str = "local/files/deleted";
pub const TYPE_ROOT_CONFIG: &str = "local/files/root-config";
pub const TYPE_WATCHER_CONFIG: &str = "local/files/watcher-config";
pub const TYPE_WRITE_REQUEST: &str = "local/files/write-request";
pub const TYPE_WATCH_REQUEST: &str = "local/files/watch-request";

/// §2.1 — file entity.
#[derive(Debug, Clone)]
pub struct FileData {
    pub path: String,
    pub size: u64,
    pub modified_at: Option<u64>,
    pub content: Hash,
    pub media_type: Option<String>,
    pub written: bool,
}

impl FileData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(6);
        entries.push((text("path"), text(self.path.clone())));
        entries.push((text("size"), Value::Integer(self.size.into())));
        if let Some(m) = self.modified_at {
            entries.push((text("modified_at"), Value::Integer(m.into())));
        }
        entries.push((text("content"), hash_to_record(&self.content)));
        if let Some(ref mt) = self.media_type {
            entries.push((text("media_type"), text(mt.clone())));
        }
        if self.written {
            entries.push((text("written"), Value::Bool(true)));
        }
        let data = to_ecf(&Value::Map(entries));
        Entity::new(TYPE_FILE, data).map_err(|e| e.to_string())
    }

    /// Decode a `local/files/file` entity — another peer's handler wrote it,
    /// so a missing or mistyped **required** member (`path`, `size`,
    /// `content`) is an error, never a default. An absent optional member
    /// decodes as `None` / `false`; an unknown member is ignored.
    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        let v = decode_record(e, TYPE_FILE)?;
        Ok(FileData {
            path: required_text(&v, "path")?,
            size: required_u64(&v, "size")?,
            modified_at: optional_u64(&v, "modified_at")?,
            content: decode_hash_record(required(&v, "content")?)?,
            media_type: optional_text(&v, "media_type")?,
            written: optional_bool(&v, "written")?.unwrap_or(false),
        })
    }
}

/// APP-CONVENTION-FILES F-2 — the file record bound at a path: its bytes, and
/// nothing a disk observed. The name is the last segment of the path, so there
/// is no `path`. `media_type` is present only where a writer declared one,
/// never an extension guess. `modified_at` is the writer's time, which an
/// indexing bridge takes from the disk once, when it indexes new bytes (F-3
/// holds it after that). The disk's own observations stay in the stat cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppFileData {
    pub content: Hash,
    pub size: u64,
    pub media_type: Option<String>,
    pub modified_at: Option<u64>,
}

impl AppFileData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(4);
        entries.push((text("content"), hash_to_record(&self.content)));
        entries.push((text("size"), Value::Integer(self.size.into())));
        if let Some(ref mt) = self.media_type {
            entries.push((text("media_type"), text(mt.clone())));
        }
        if let Some(m) = self.modified_at {
            entries.push((text("modified_at"), Value::Integer(m.into())));
        }
        let data = to_ecf(&Value::Map(entries));
        Entity::new(TYPE_APP_FILE, data).map_err(|e| e.to_string())
    }

    /// Decode an `app/files/file`. The type is checked first (F-8), and a
    /// missing or mistyped `content` or `size` is an error, never a default.
    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        let v = decode_record(e, TYPE_APP_FILE)?;
        Ok(AppFileData {
            content: decode_hash_record(required(&v, "content")?)?,
            size: required_u64(&v, "size")?,
            media_type: optional_text(&v, "media_type")?,
            modified_at: optional_u64(&v, "modified_at")?,
        })
    }
}

/// The blob a bound file record names, and its `size`: an `app/files/file`,
/// or v1.5's `local/files/file` from a peer that has not built L-1. `None`
/// for any other type (F-8), a record that does not decode, or a zero hash.
pub fn file_record_content(e: &Entity) -> Option<(Hash, u64)> {
    let (content, size) = match e.entity_type.as_str() {
        TYPE_APP_FILE => AppFileData::from_entity(e)
            .map(|d| (d.content, d.size))
            .ok()?,
        TYPE_FILE => FileData::from_entity(e).map(|d| (d.content, d.size)).ok()?,
        _ => return None,
    };
    (!content.is_zero()).then_some((content, size))
}

/// §2.2 — directory listing.
#[derive(Debug, Clone)]
pub struct DirectoryData {
    pub path: String,
    pub children: Vec<DirectoryEntryData>,
    pub modified_at: Option<u64>,
}

impl DirectoryData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(3);
        entries.push((text("path"), text(self.path.clone())));
        if !self.children.is_empty() {
            let arr = Value::Array(self.children.iter().map(directory_entry_to_value).collect());
            entries.push((text("children"), arr));
        }
        if let Some(m) = self.modified_at {
            entries.push((text("modified_at"), Value::Integer(m.into())));
        }
        let data = to_ecf(&Value::Map(entries));
        Entity::new(TYPE_DIRECTORY, data).map_err(|e| e.to_string())
    }

    /// Decode a `local/files/directory` entity, `children` included and in
    /// wire order. Absent `children` decodes to an empty list, which is the
    /// one spelling the encoder writes for none.
    ///
    /// ⚠ **All-or-nothing on `children`, deliberately**: one row missing a
    /// required member makes the whole directory an `Err`. A replica syncing
    /// the tree wants that answer. A listing with a person in front of it
    /// usually does not — decode the rows yourself with
    /// [`DirectoryEntryData::from_value`] and choose what a bad row costs.
    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        let v = decode_record(e, TYPE_DIRECTORY)?;
        let children = match v.get("children") {
            None => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(DirectoryEntryData::from_value)
                .collect::<Result<_, _>>()?,
            Some(_) => return Err("children: not an array".into()),
        };
        Ok(DirectoryData {
            path: required_text(&v, "path")?,
            children,
            modified_at: optional_u64(&v, "modified_at")?,
        })
    }
}

/// §2.3 — directory entry within a listing.
#[derive(Debug, Clone)]
pub struct DirectoryEntryData {
    pub name: String,
    pub entity_path: String,
    pub entry_type: String,
    pub size: Option<u64>,
    pub modified_at: Option<u64>,
}

impl DirectoryEntryData {
    /// Decode one element of a directory's `children` array (§2.3, a bare
    /// map — the entry is a typed-struct field, not an entity).
    pub fn from_value(v: &Value) -> Result<Self, String> {
        if v.as_map().is_none() {
            return Err("directory entry: not a map".into());
        }
        Ok(DirectoryEntryData {
            name: required_text(v, "name")?,
            entity_path: required_text(v, "entity_path")?,
            entry_type: required_text(v, "entry_type")?,
            size: optional_u64(v, "size")?,
            modified_at: optional_u64(v, "modified_at")?,
        })
    }

    /// Encode as one element of a directory's `children` array.
    pub fn to_value(&self) -> Value {
        directory_entry_to_value(self)
    }
}

fn directory_entry_to_value(e: &DirectoryEntryData) -> Value {
    let mut entries: Vec<(Value, Value)> = Vec::with_capacity(5);
    entries.push((text("name"), text(e.name.clone())));
    entries.push((text("entity_path"), text(e.entity_path.clone())));
    entries.push((text("entry_type"), text(e.entry_type.clone())));
    if let Some(s) = e.size {
        entries.push((text("size"), Value::Integer(s.into())));
    }
    if let Some(m) = e.modified_at {
        entries.push((text("modified_at"), Value::Integer(m.into())));
    }
    Value::Map(entries)
}

/// §2.4 — deletion confirmation.
#[derive(Debug, Clone)]
pub struct DeletedData {
    pub path: String,
    pub existed: bool,
}

impl DeletedData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let data = to_ecf(&Value::Map(vec![
            (text("path"), text(self.path.clone())),
            (text("existed"), Value::Bool(self.existed)),
        ]));
        Entity::new(TYPE_DELETED, data).map_err(|e| e.to_string())
    }

    /// Decode a `local/files/deleted` entity. Both members are required.
    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        let v = decode_record(e, TYPE_DELETED)?;
        Ok(DeletedData {
            path: required_text(&v, "path")?,
            existed: optional_bool(&v, "existed")?
                .ok_or_else(|| "existed: required member absent".to_string())?,
        })
    }
}

/// §2.5 — root mapping configuration.
#[derive(Debug, Clone, Default)]
pub struct RootConfigData {
    pub prefix: String,
    pub filesystem_root: String,
    pub read_only: bool,
    pub exclude: Vec<String>,
    pub include: Vec<String>,
    pub publish_descriptors: bool,
}

impl RootConfigData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(6);
        entries.push((text("prefix"), text(self.prefix.clone())));
        entries.push((text("filesystem_root"), text(self.filesystem_root.clone())));
        if self.read_only {
            entries.push((text("read_only"), Value::Bool(true)));
        }
        if !self.exclude.is_empty() {
            entries.push((
                text("exclude"),
                Value::Array(self.exclude.iter().cloned().map(text).collect()),
            ));
        }
        if !self.include.is_empty() {
            entries.push((
                text("include"),
                Value::Array(self.include.iter().cloned().map(text).collect()),
            ));
        }
        if self.publish_descriptors {
            entries.push((text("publish_descriptors"), Value::Bool(true)));
        }
        let data = to_ecf(&Value::Map(entries));
        Entity::new(TYPE_ROOT_CONFIG, data).map_err(|e| e.to_string())
    }

    #[allow(clippy::field_reassign_with_default)] // decode idiom: default then fill per-key
    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        let v: Value =
            ciborium::from_reader(e.data.as_slice()).map_err(|err| format!("cbor: {err}"))?;
        let mut out = RootConfigData::default();
        out.prefix = v
            .get("prefix")
            .and_then(|x| x.as_text().map(String::from))
            .unwrap_or_default();
        out.filesystem_root = v
            .get("filesystem_root")
            .and_then(|x| x.as_text().map(String::from))
            .unwrap_or_default();
        out.read_only = v
            .get("read_only")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        out.exclude = string_array(v.get("exclude"));
        out.include = string_array(v.get("include"));
        out.publish_descriptors = v
            .get("publish_descriptors")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        Ok(out)
    }
}

/// §2.6 — file watcher configuration.
#[derive(Debug, Clone)]
pub struct WatcherConfigData {
    pub root_name: String,
    pub status: String,
    pub debounce_ms: Option<u64>,
    pub error_message: Option<String>,
}

impl WatcherConfigData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(4);
        entries.push((text("root_name"), text(self.root_name.clone())));
        entries.push((text("status"), text(self.status.clone())));
        if let Some(d) = self.debounce_ms {
            entries.push((text("debounce_ms"), Value::Integer(d.into())));
        }
        if let Some(ref msg) = self.error_message {
            entries.push((text("error_message"), text(msg.clone())));
        }
        let data = to_ecf(&Value::Map(entries));
        Entity::new(TYPE_WATCHER_CONFIG, data).map_err(|e| e.to_string())
    }
}

/// §3.2 — write-request params.
#[derive(Debug, Clone, Default)]
pub struct WriteRequestData {
    pub bytes: Option<Vec<u8>>,
    pub content: Option<Hash>,
    pub media_type: Option<String>,
    pub create_dirs: bool,
}

impl WriteRequestData {
    #[allow(clippy::field_reassign_with_default)] // decode idiom: default then fill per-key
    pub fn from_params(e: &Entity) -> Result<Self, String> {
        let v: Value =
            ciborium::from_reader(e.data.as_slice()).map_err(|err| format!("cbor: {err}"))?;
        let mut out = WriteRequestData::default();
        out.bytes = v.get("bytes").and_then(|x| x.as_bytes().cloned());
        out.content = match v.get("content") {
            Some(Value::Null) | None => None,
            Some(h) => Some(decode_hash_record(h)?),
        };
        out.media_type = v
            .get("media_type")
            .and_then(|x| x.as_text().map(String::from));
        out.create_dirs = v
            .get("create_dirs")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        Ok(out)
    }
}

/// §3.3 — watch-request params.
#[derive(Debug, Clone, Default)]
pub struct WatchRequestData {
    pub root_name: String,
    pub action: Option<String>,
    pub debounce_ms: Option<u64>,
}

impl WatchRequestData {
    #[allow(clippy::field_reassign_with_default)] // decode idiom: default then fill per-key
    pub fn from_params(e: &Entity) -> Result<Self, String> {
        let v: Value =
            ciborium::from_reader(e.data.as_slice()).map_err(|err| format!("cbor: {err}"))?;
        let mut out = WatchRequestData::default();
        out.root_name = v
            .get("root_name")
            .and_then(|x| x.as_text().map(String::from))
            .unwrap_or_default();
        out.action = v.get("action").and_then(|x| x.as_text().map(String::from));
        out.debounce_ms = v.get("debounce_ms").and_then(value_to_u64);
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Encode a `Hash` as the **single-field** wire form: a 33-byte CBOR
/// bstr (algorithm || digest). Used for `system/hash` fields embedded
/// directly in typed structs (e.g., `FileData.content`,
/// `WriteRequestData.content`). Arrays of `system/hash` use the flat
/// record form `{format_code, digest}` per ENTITY-NATIVE-TYPE-SYSTEM
/// §2.8 — that's a separate code path.
pub(crate) fn hash_to_record(h: &Hash) -> Value {
    Value::Bytes(h.to_bytes())
}

/// Decode a `system/hash` field: the 33-byte bstr `hash_to_record` writes.
pub fn decode_hash_record(v: &Value) -> Result<Hash, String> {
    let bytes = v
        .as_bytes()
        .ok_or_else(|| "hash field not a bstr".to_string())?;
    Hash::from_bytes(bytes).map_err(|e| e.to_string())
}

/// A CBOR unsigned integer as `u64`; `None` for any other value.
pub fn value_to_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Integer(i) => (*i).try_into().ok(),
        _ => None,
    }
}

fn string_array(v: Option<&Value>) -> Vec<String> {
    v.and_then(|x| x.as_array().cloned())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.as_text().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// The record behind a decoder: `e` must carry `expected_type` and its data
/// must be a CBOR map.
fn decode_record(e: &Entity, expected_type: &str) -> Result<Value, String> {
    if e.entity_type != expected_type {
        return Err(format!(
            "expected a {expected_type} entity, got {}",
            e.entity_type
        ));
    }
    let v: Value =
        ciborium::from_reader(e.data.as_slice()).map_err(|err| format!("cbor: {err}"))?;
    if v.as_map().is_none() {
        return Err(format!("{expected_type}: data is not a map"));
    }
    Ok(v)
}

fn required<'v>(v: &'v Value, key: &str) -> Result<&'v Value, String> {
    v.get(key)
        .ok_or_else(|| format!("{key}: required member absent"))
}

fn required_text(v: &Value, key: &str) -> Result<String, String> {
    required(v, key)?
        .as_text()
        .map(String::from)
        .ok_or_else(|| format!("{key}: not a text string"))
}

fn required_u64(v: &Value, key: &str) -> Result<u64, String> {
    value_to_u64(required(v, key)?).ok_or_else(|| format!("{key}: not an unsigned integer"))
}

fn optional_u64(v: &Value, key: &str) -> Result<Option<u64>, String> {
    v.get(key)
        .map(|x| value_to_u64(x).ok_or_else(|| format!("{key}: not an unsigned integer")))
        .transpose()
}

fn optional_text(v: &Value, key: &str) -> Result<Option<String>, String> {
    v.get(key)
        .map(|x| {
            x.as_text()
                .map(String::from)
                .ok_or_else(|| format!("{key}: not a text string"))
        })
        .transpose()
}

fn optional_bool(v: &Value, key: &str) -> Result<Option<bool>, String> {
    v.get(key)
        .map(|x| x.as_bool().ok_or_else(|| format!("{key}: not a bool")))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(b: u8) -> Hash {
        Hash::new(0, [b; 32])
    }

    /// Every decoder reads back what its encoder wrote, including the shapes
    /// a hand decoder gets wrong: optionals the encoder OMITS (`written`
    /// false, no `media_type`, no `modified_at`), `u32::MAX`+1 sizes, an
    /// empty `children`, and the children's order.
    #[test]
    fn every_record_a_replica_reads_round_trips_through_the_encoder() {
        for f in [
            FileData {
                path: "readme.md".into(),
                size: u64::from(u32::MAX) + 1,
                modified_at: Some(1_700_000_000_000),
                content: h(7),
                media_type: Some("text/markdown".into()),
                written: true,
            },
            FileData {
                path: "bare".into(),
                size: 0,
                modified_at: None,
                content: h(1),
                media_type: None,
                written: false,
            },
        ] {
            let back = FileData::from_entity(&f.to_entity().unwrap()).unwrap();
            assert_eq!(back.path, f.path);
            assert_eq!(back.size, f.size);
            assert_eq!(back.modified_at, f.modified_at);
            assert_eq!(back.content, f.content);
            assert_eq!(back.media_type, f.media_type);
            assert_eq!(back.written, f.written);
        }

        let entry = |n: &str, t: &str, size| DirectoryEntryData {
            name: n.into(),
            entity_path: format!("/p/local/files/{n}"),
            entry_type: t.into(),
            size,
            modified_at: None,
        };
        let d = DirectoryData {
            path: "src".into(),
            children: vec![
                entry("b.rs", "file", Some(3)),
                entry("a", "directory", None),
            ],
            modified_at: Some(5),
        };
        let back = DirectoryData::from_entity(&d.to_entity().unwrap()).unwrap();
        assert_eq!(back.path, "src");
        assert_eq!(back.modified_at, Some(5));
        let names: Vec<_> = back.children.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["b.rs", "a"], "wire order, not re-sorted");
        assert_eq!(back.children[0].size, Some(3));
        assert_eq!(back.children[1].size, None);
        assert_eq!(back.children[1].entry_type, "directory");
        assert_eq!(back.children[0].entity_path, "/p/local/files/b.rs");

        let empty = DirectoryData {
            path: "".into(),
            children: vec![],
            modified_at: None,
        };
        let back = DirectoryData::from_entity(&empty.to_entity().unwrap()).unwrap();
        assert!(back.children.is_empty());

        for existed in [true, false] {
            let del = DeletedData {
                path: "gone".into(),
                existed,
            };
            let back = DeletedData::from_entity(&del.to_entity().unwrap()).unwrap();
            assert_eq!((back.path.as_str(), back.existed), ("gone", existed));
        }
    }

    /// The bytes came from another peer, so a missing required member is an
    /// error and not a zero — a defaulted `size` or `content` would hand a
    /// browser a file that is silently empty.
    #[test]
    fn a_missing_required_member_is_refused_not_defaulted() {
        let without = |drop: &str| {
            let mut m = vec![
                (text("path"), text("x")),
                (text("size"), Value::Integer(1.into())),
                (text("content"), hash_to_record(&h(2))),
            ];
            m.retain(|(k, _)| k.as_text() != Some(drop));
            Entity::new(TYPE_FILE, to_ecf(&Value::Map(m))).unwrap()
        };
        for member in ["path", "size", "content"] {
            let err = FileData::from_entity(&without(member)).unwrap_err();
            assert!(err.contains(member), "{member}: {err}");
        }
        let no_existed = Entity::new(
            TYPE_DELETED,
            to_ecf(&Value::Map(vec![(text("path"), text("x"))])),
        )
        .unwrap();
        assert!(DeletedData::from_entity(&no_existed).is_err());
        let bad_child = Entity::new(
            TYPE_DIRECTORY,
            to_ecf(&Value::Map(vec![
                (text("path"), text("d")),
                (
                    text("children"),
                    Value::Array(vec![Value::Map(vec![(text("name"), text("n"))])]),
                ),
            ])),
        )
        .unwrap();
        assert!(DirectoryData::from_entity(&bad_child).is_err());
    }

    /// A decoder asked to read the wrong type says so, rather than reading a
    /// directory's `path` as a file with no content.
    #[test]
    fn a_decoder_refuses_another_records_type() {
        let dir = DirectoryData {
            path: "d".into(),
            children: vec![],
            modified_at: None,
        }
        .to_entity()
        .unwrap();
        assert!(FileData::from_entity(&dir).unwrap_err().contains(TYPE_FILE));
        assert!(DeletedData::from_entity(&dir).is_err());
    }
}
