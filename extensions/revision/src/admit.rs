//! ⛔ **core -L at REVISION: a version, snapshot or hash the caller NAMES admits
//! nothing by itself** (`PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-
//! AUTHORITY-TO-NOTHING` L1–L3, Amendments 2, 3 and 5; A-67 DRAFT 3 §1–§3 and
//! Amendment 2 §14.1).
//!
//! The content store holds every principal's versions at once and dedups
//! across them, so *held* is never a read grant (L3). A version the request
//! names is admitted only when it was **supplied** in this operation (what a
//! `pull` received) or is **readable**: the principal may `get` the history's
//! prefix ITSELF (Amendment 5 item 2) and the version is reachable by parent
//! links from a reference that history keeps — its head, its branches, its tags
//! (Amendment 2 item 2). An inadmissible version answers exactly as a version
//! not held (L2): one code per object (`version_not_found`,
//! `snapshot_not_found`, `base_not_found`), the same message, at the same step,
//! because both go through [`RevisionHandler::admit_version`].
//!
//! ⚠ **Remote-tracking references are NOT anchors here.** Our `fetch` has no
//! client mode and writes no `remotes/*` reference; the only writer is `push`,
//! which writes the local head (already an anchor). A `remotes/*` binding can
//! otherwise only come from a direct `put`, the administrative road (Amendment
//! 3 item 3), and admitting from it is the arm go held (`entity-core-go`
//! `ROUTING-2026-11-20-c-…` §4) until client-mode fetch admits what it writes.
//!
//! **Who is judged** is [`Reader`]: §6.8 row 1 (a principal) is; a peer-root
//! dispatch is the peer's own act and reads what it holds (-L §3: *"A peer's own
//! act … is not judged by it"*); a dispatch with neither reads NOTHING (`-C`
//! Amendment 1, KEPT §3f.5 H-13): an absent principal is DENY, never the peer.

use std::collections::{HashMap, HashSet};

use super::*;

/// The bound on [`RevisionHandler::reachable`]: the number of distinct
/// versions it loads, over every reference it starts from. A version further
/// than this from every reference is NOT admitted — the bound fails closed and
/// the answer is the one a version not held gets (-L Amendment 2 item 1: *"the
/// rule fixes the answer, not the method"*, so a peer may bound its walk).
pub(crate) const ADMIT_WALK_LIMIT: usize = 1 << 16;

/// Whose read decides what this dispatch may name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Reader {
    /// §6.8 row 3, the peer acting as owner: not judged by -L.
    Owner,
    /// §6.8 row 1: a principal's authority is exercised, so -L judges it.
    Principal,
    /// No principal and not the peer's own act: reads nothing (`-C` Am. 1).
    Nobody,
}

pub(crate) fn reader(ctx: &HandlerContext) -> Reader {
    if ctx.peer_root {
        Reader::Owner
    } else if ctx.principal_capability.is_some() {
        Reader::Principal
    } else {
        Reader::Nobody
    }
}

/// ⛔ **H-13** (KEPT §3f.5 `[MUST]`; `-C` Amendment 1): *"A revision operation
/// that serves no principal and is not the peer's own act has no authority for
/// its binding writes. It refuses `403 capability_denied` before its first
/// write, and binds nothing."* Called at the top of every writing operation,
/// before any read that could precede a write.
pub(crate) fn refuse_no_principal(ctx: &HandlerContext, op: &str) -> Option<HandlerResult> {
    (reader(ctx) == Reader::Nobody).then(|| {
        error_result(
            STATUS_FORBIDDEN,
            "capability_denied",
            &format!("{op}: no principal, and not the peer's own act (H-13)"),
        )
    })
}

/// The one not-held answer for a VERSION (A-67 §14.1: *"version: `404
/// version_not_found`"*). Its bytes are a function of `what` alone, so an
/// inadmissible version and one not held answer alike (L2).
pub(crate) fn version_not_found(what: &str) -> HandlerResult {
    error_result(
        STATUS_NOT_FOUND,
        "version_not_found",
        &format!("{what} not found"),
    )
}

/// What a request SUPPLIED (-L §3 arm 1): entities this operation received,
/// keyed by the hash the PEER computed — a mis-keyed or mis-stamped entry
/// supplies nothing.
pub(crate) type Supplied = HashMap<Hash, Entity>;

pub(crate) fn supplied_entity<'a>(supplied: Option<&'a Supplied>, h: &Hash) -> Option<&'a Entity> {
    supplied?
        .get(h)
        .filter(|e| e.content_hash == *h && e.validate().is_ok())
}

/// What of a trie a principal may be SERVED by raw node transfer (A-67 §14.1,
/// the *"REVISION §9.3; `fetch-entities`: a mixed node"* row; arch
/// `ROUTING-2026-11-21-r` G-20d-4): a leaf readable at a path it is bound at
/// (-L Amendment 3 item 6), and a node only when the principal may read EVERY
/// binding beneath it — a HAMT node cannot be filtered (a filtered node has a
/// different hash), so a node naming an unreadable binding is withheld whole
/// and answers as not held.
#[derive(Default)]
pub(crate) struct Servable {
    all: bool,
    nodes: HashSet<Hash>,
    leaves: HashSet<Hash>,
    /// Every node and leaf hash the walk met that is NOT served.
    withheld: HashSet<Hash>,
}

impl Servable {
    pub(crate) fn everything() -> Self {
        Self {
            all: true,
            ..Default::default()
        }
    }

    pub(crate) fn serves(&self, h: &Hash) -> bool {
        self.all || self.nodes.contains(h) || self.leaves.contains(h)
    }

    /// The hashes met and not served — what a transfer collector must treat
    /// as already held by the receiver (it is answered as not held, never as
    /// a refusal of its own).
    pub(crate) fn withheld(&self) -> &HashSet<Hash> {
        &self.withheld
    }
}

/// ⛔ **The ONE per-path predicate of a history** (-L Amendment 3 item 6; A-67
/// §15.3): may the principal `get` the binding whose key, relative to the
/// history's tree prefix, is `key`? Every operation that answers per path —
/// `fetch`, `fetch-diff`, `fetch-entities`, `diff`, `status` — asks it here,
/// so the rule is stated once ([`RevisionHandler::may_get`], memoized per
/// path).
pub(crate) struct PathReader<'a> {
    handler: &'a RevisionHandler,
    ctx: &'a HandlerContext,
    tree_prefix: String,
    memo: std::sync::Mutex<HashMap<String, bool>>,
}

impl PathReader<'_> {
    pub(crate) fn may_read(&self, key: &str) -> bool {
        let path = format!("{}{key}", self.tree_prefix);
        let mut memo = self.memo.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ok) = memo.get(&path) {
            return *ok;
        }
        let ok = self.handler.may_get(self.ctx, &path);
        memo.insert(path, ok);
        ok
    }
}

/// One trie walk under a [`PathReader`], memoized across every root it is
/// asked about: `(any readable, any unreadable)` beneath a node. A node not
/// held binds nothing here.
struct ServableWalk<'r, 'p> {
    read: trie::NodeReader<'r>,
    paths: &'p PathReader<'p>,
    stats: HashMap<Hash, (bool, bool)>,
    leaves_ok: HashSet<Hash>,
    leaves_seen: HashSet<Hash>,
}

impl ServableWalk<'_, '_> {
    fn walk(&mut self, h: Hash) -> (bool, bool) {
        if let Some(s) = self.stats.get(&h) {
            return *s;
        }
        let Some(node) = trie::load_trie_node_with(self.read, h) else {
            return (false, false);
        };
        let mut s = (false, false);
        for entry in &node.data {
            match entry {
                trie::Entry::Bucket(b) => {
                    for (key, value) in b {
                        let ok = self.paths.may_read(key);
                        self.leaves_seen.insert(*value);
                        if ok {
                            s.0 = true;
                            self.leaves_ok.insert(*value);
                        } else {
                            s.1 = true;
                        }
                    }
                }
                trie::Entry::Link(child) => {
                    let c = self.walk(*child);
                    s.0 |= c.0;
                    s.1 |= c.1;
                }
            }
        }
        self.stats.insert(h, s);
        s
    }
}

impl RevisionHandler {
    /// The principal's tree `get` on `path`, in `system/tree`'s frame (-L
    /// Amendment 5 item 3), with REVISION's serve bound as the ceiling (§6.8
    /// row 1: *"both MUST pass"*).
    pub(crate) fn may_get(&self, ctx: &HandlerContext, path: &str) -> bool {
        match reader(ctx) {
            Reader::Owner => true,
            Reader::Principal => ctx
                .check_caller_path("get", path, "system/tree", &self.local_peer_id)
                .is_ok(),
            Reader::Nobody => false,
        }
    }

    /// ⛔ **-L Amendment 5 item 2: a history is readable only to a principal
    /// whose `get` of the history's prefix ITSELF passes `check_caller_path`.**
    /// A version is metadata about the whole prefix, so `get` under a subtree
    /// reads none of it.
    pub(crate) fn history_readable(&self, ctx: &HandlerContext, prefix: &str) -> bool {
        self.may_get(ctx, &self.qualify_tree_prefix(prefix))
    }

    /// Amendment 5 item 2 at every operation that reads a history's references
    /// or walks from them (A-67 §15.3: `log`, `fetch`, `fetch-diff`, `diff`,
    /// `find-ancestor`, `status`, and `branch` and `tag` `list`):
    /// **`403 capability_denied`**, decided by the caller's capability alone,
    /// before anything is read and never by what the store holds (go `-21-b`
    /// §1.3 item 4) — one answer whether or not the history exists. Without it
    /// a caller under a short grant was served `200` with everything withheld
    /// and converged to nothing.
    pub(crate) fn history_refusal(
        &self,
        ctx: &HandlerContext,
        prefix: &str,
        op: &str,
    ) -> Option<HandlerResult> {
        (!self.history_readable(ctx, prefix)).then(|| {
            error_result(
                STATUS_FORBIDDEN,
                "capability_denied",
                &format!(
                    "{op}: reading the history of {} needs system/tree get on the prefix \
                     itself (core -L Amendment 5 item 2)",
                    self.qualify_tree_prefix(prefix)
                ),
            )
        })
    }

    /// The [`PathReader`] over `prefix`'s history for the principal of `ctx`.
    pub(crate) fn path_reader<'a>(
        &'a self,
        ctx: &'a HandlerContext,
        prefix: &str,
    ) -> PathReader<'a> {
        PathReader {
            handler: self,
            ctx,
            tree_prefix: self.qualify_tree_prefix(prefix),
            memo: Default::default(),
        }
    }

    /// Every reference the history at `ph` keeps that anchors admission:
    /// head, `branches/*`, `tags/*` (see the module note on `remotes/*`).
    pub(crate) async fn version_anchors(&self, ph: &str) -> Result<Vec<Hash>, RevError> {
        let pid = &self.local_peer_id;
        let mut out = Vec::new();
        if let Some(h) = self.location_index.lookup(&rev_head_path(pid, ph)).await? {
            out.push(h);
        }
        for list in [rev_branches_prefix(pid, ph), rev_tags_prefix(pid, ph)] {
            for e in entity_store::scan_all(self.location_index.as_ref(), &list).await? {
                out.push(e.hash);
            }
        }
        Ok(out)
    }

    /// Breadth-first over parent links from `anchors`, loading at most
    /// [`ADMIT_WALK_LIMIT`] versions: the first version `hit` accepts, as its
    /// decoded entry. ⛔ A version this peer holds and cannot READ is `Err`
    /// (K-41), never *not reachable*.
    async fn reach(
        &self,
        anchors: &[Hash],
        hit: impl Fn(&Hash, &RevisionEntryData) -> bool,
    ) -> Result<Option<RevisionEntryData>, RevError> {
        let mut seen: HashSet<Hash> = HashSet::new();
        let mut queue: std::collections::VecDeque<Hash> = std::collections::VecDeque::new();
        for a in anchors {
            if !a.is_zero() && seen.insert(*a) {
                queue.push_back(*a);
            }
        }
        let mut loaded = 0usize;
        while let Some(cur) = queue.pop_front() {
            if loaded >= ADMIT_WALK_LIMIT {
                return Ok(None);
            }
            loaded += 1;
            let Some(entry) = self
                .content_store
                .load(&cur)
                .await?
                .and_then(|e| decode_revision_entry(&e))
            else {
                continue;
            };
            if hit(&cur, &entry) {
                return Ok(Some(entry));
            }
            for p in &entry.parents {
                if seen.insert(*p) {
                    queue.push_back(*p);
                }
            }
        }
        Ok(None)
    }

    /// ⛔ **The one admission of a version the request names** (A-67 §1/§3,
    /// §14.1; -L L1–L3). `Some(entry)` when admitted, `None` — to be answered
    /// as a version not held, with that answer's bytes — otherwise:
    ///
    /// - **supplied** in this operation (`supplied`, what a `pull` received);
    /// - **owner** (§6.8 row 3): held and a `system/revision/entry`;
    /// - **principal**: the history is readable ([`Self::history_readable`])
    ///   and the version is reachable from its head, branches or tags;
    /// - **nobody**: never.
    pub(crate) async fn admit_version(
        &self,
        ctx: &HandlerContext,
        prefix: &str,
        version: Hash,
        supplied: Option<&Supplied>,
    ) -> Result<Option<RevisionEntryData>, RevError> {
        if version.is_zero() {
            return Ok(None);
        }
        if let Some(entry) = supplied_entity(supplied, &version).and_then(decode_revision_entry) {
            return Ok(Some(entry));
        }
        match reader(ctx) {
            Reader::Owner => Ok(self
                .content_store
                .load(&version)
                .await?
                .and_then(|e| decode_revision_entry(&e))),
            Reader::Principal => {
                if !self.history_readable(ctx, prefix) {
                    return Ok(None);
                }
                let ph = prefix_hash(&resolve_prefix(prefix, &self.local_peer_id));
                let anchors = self.version_anchors(&ph).await?;
                self.reach(&anchors, |h, _| *h == version).await
            }
            Reader::Nobody => Ok(None),
        }
    }

    /// A-67 §1's `resolve` row: `resolved` is admitted only if it is bound at
    /// the conflict's original path or at its conflict path and the caller may
    /// `get` that path — and held. An owner's resolve is not judged: held.
    pub(crate) async fn admit_resolved(
        &self,
        ctx: &HandlerContext,
        original_path: &str,
        conflict_path: &str,
        resolved: Hash,
    ) -> Result<bool, RevError> {
        if resolved.is_zero() || !self.content_store.has(&resolved) {
            return Ok(false);
        }
        if reader(ctx) == Reader::Owner {
            return Ok(true);
        }
        for p in [original_path, conflict_path] {
            if self.location_index.lookup(p).await? == Some(resolved) && self.may_get(ctx, p) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// A-67 §12.3's `fetch-entities` row: a caller-named trie root is admitted
    /// only as the root of a version reachable from a reference of `prefix`'s
    /// history, which the principal may read. Applied to every reader: the
    /// responder serves a transfer of its own history and nothing else (§4.4.7
    /// I3, which this always was, from the head alone).
    pub(crate) async fn admit_snapshot_root(
        &self,
        ctx: &HandlerContext,
        prefix: &str,
        root: Hash,
    ) -> Result<bool, RevError> {
        if root.is_zero() || !self.history_readable(ctx, prefix) {
            return Ok(false);
        }
        let ph = prefix_hash(&resolve_prefix(prefix, &self.local_peer_id));
        let anchors = self.version_anchors(&ph).await?;
        Ok(self.reach(&anchors, |_, e| e.root == root).await?.is_some())
    }

    /// Whether `version` is in `prefix`'s history (reachable from a
    /// reference), regardless of who asks: what a supplied version is NOT
    /// when its trie must be admitted separately.
    pub(crate) async fn in_history(&self, prefix: &str, version: Hash) -> Result<bool, RevError> {
        let ph = prefix_hash(&resolve_prefix(prefix, &self.local_peer_id));
        let anchors = self.version_anchors(&ph).await?;
        Ok(self.reach(&anchors, |h, _| *h == version).await?.is_some())
    }

    /// Every version reachable from `prefix`'s references, as a set (bounded
    /// like [`Self::reach`]; past the bound a version is not in it, which fails
    /// closed: its trie is admitted again).
    pub(crate) async fn history_set(&self, prefix: &str) -> Result<HashSet<Hash>, RevError> {
        let ph = prefix_hash(&resolve_prefix(prefix, &self.local_peer_id));
        let anchors = self.version_anchors(&ph).await?;
        let mut seen: HashSet<Hash> = HashSet::new();
        let mut queue: std::collections::VecDeque<Hash> = anchors
            .into_iter()
            .filter(|a| !a.is_zero())
            .filter(|a| seen.insert(*a))
            .collect();
        let mut out = HashSet::new();
        let mut loaded = 0usize;
        while let Some(cur) = queue.pop_front() {
            if loaded >= ADMIT_WALK_LIMIT {
                break;
            }
            loaded += 1;
            let Some(entry) = self
                .content_store
                .load(&cur)
                .await?
                .and_then(|e| decode_revision_entry(&e))
            else {
                continue;
            };
            out.insert(cur);
            for p in &entry.parents {
                if seen.insert(*p) {
                    queue.push_back(*p);
                }
            }
        }
        Ok(out)
    }

    /// The trie roots of every version held now and reachable by parent links
    /// from `head` that is NOT in `history` — what a merge of `head` would make
    /// reachable for the first time (-L Amendment 5 item 1: *"ancestors
    /// included, and not only the head's"*). A version not held ends its
    /// branch of the walk.
    pub(crate) async fn versions_to_admit(
        &self,
        head: Hash,
        history: &HashSet<Hash>,
    ) -> Result<Vec<Hash>, RevError> {
        let mut out = Vec::new();
        let mut seen: HashSet<Hash> = HashSet::from([head]);
        let mut queue = std::collections::VecDeque::from([head]);
        while let Some(cur) = queue.pop_front() {
            if history.contains(&cur) {
                continue;
            }
            let Some(entry) = self
                .content_store
                .load(&cur)
                .await?
                .and_then(|e| decode_revision_entry(&e))
            else {
                continue;
            };
            out.push(entry.root);
            for p in &entry.parents {
                if seen.insert(*p) {
                    queue.push_back(*p);
                }
            }
        }
        Ok(out)
    }

    /// [`Servable`] over every trie in `roots`, for the principal of `ctx`
    /// (an owner is served everything held). ⛔ A node held and unreadable is
    /// `Err` (K-41), never a node withheld.
    pub(crate) async fn servable(
        &self,
        ctx: &HandlerContext,
        prefix: &str,
        roots: &[Hash],
    ) -> Result<Servable, RevError> {
        if reader(ctx) == Reader::Owner {
            return Ok(Servable::everything());
        }
        let paths = self.path_reader(ctx, prefix);
        let roots = roots.to_vec();
        let out = entity_store::load_for_sync_walk(
            self.content_store.as_ref(),
            &Default::default(),
            |read| {
                let mut w = ServableWalk {
                    read,
                    paths: &paths,
                    stats: HashMap::new(),
                    leaves_ok: HashSet::new(),
                    leaves_seen: HashSet::new(),
                };
                for r in &roots {
                    w.walk(*r);
                }
                let nodes: HashSet<Hash> = w
                    .stats
                    .iter()
                    .filter(|(_, (_, unreadable))| !unreadable)
                    .map(|(h, _)| *h)
                    .collect();
                let withheld: HashSet<Hash> = w
                    .stats
                    .keys()
                    .filter(|h| !nodes.contains(*h))
                    .chain(w.leaves_seen.iter().filter(|h| !w.leaves_ok.contains(*h)))
                    .copied()
                    .collect();
                Servable {
                    all: false,
                    nodes,
                    leaves: w.leaves_ok,
                    withheld,
                }
            },
        )
        .await?;
        Ok(out)
    }

    /// What of `prefix`'s history the principal may read LOCALLY, as a
    /// predicate over trie hashes (-L Amendment 3 items 2, 5, 6): every node of
    /// the trie of a version a reference points at, and every leaf of those
    /// tries bound at a path the principal may `get`. Deliberately a SUBSET of
    /// what it may read — anything outside is fetched, the safe default
    /// (Amendment 3 item 2). An owner may use everything held.
    pub(crate) async fn locally_readable(
        &self,
        ctx: &HandlerContext,
        prefix: &str,
    ) -> Result<LocallyReadable, RevError> {
        match reader(ctx) {
            Reader::Owner => return Ok(LocallyReadable::All),
            Reader::Nobody => return Ok(LocallyReadable::Set(HashSet::new())),
            Reader::Principal if !self.history_readable(ctx, prefix) => {
                return Ok(LocallyReadable::Set(HashSet::new()))
            }
            Reader::Principal => {}
        }
        let ph = prefix_hash(&resolve_prefix(prefix, &self.local_peer_id));
        let mut roots = Vec::new();
        for a in self.version_anchors(&ph).await? {
            if let Some(entry) = self
                .content_store
                .load(&a)
                .await?
                .and_then(|e| decode_revision_entry(&e))
            {
                roots.push(entry.root);
            }
        }
        let paths = self.path_reader(ctx, prefix);
        let set = entity_store::load_for_sync_walk(
            self.content_store.as_ref(),
            &Default::default(),
            |read| {
                let mut out: HashSet<Hash> = HashSet::new();
                let mut stack: Vec<Hash> = roots.clone();
                while let Some(h) = stack.pop() {
                    if h.is_zero() || out.contains(&h) {
                        continue;
                    }
                    let Some(node) = trie::load_trie_node_with(read, h) else {
                        continue;
                    };
                    out.insert(h);
                    for entry in &node.data {
                        match entry {
                            trie::Entry::Bucket(b) => {
                                for (key, value) in b {
                                    if paths.may_read(key) {
                                        out.insert(*value);
                                    }
                                }
                            }
                            trie::Entry::Link(child) => stack.push(*child),
                        }
                    }
                }
                out
            },
        )
        .await?;
        Ok(LocallyReadable::Set(set))
    }

    /// ⛔ **A version admitted only because it was SUPPLIED admits no trie by
    /// itself** (-L Amendment 3 items 2 and 5; A-67 §13.1): every node and leaf
    /// of the trie at `root` was supplied in this operation or is readable
    /// locally. A node held here for someone else and not supplied answers
    /// exactly as a node not held. `Ok(true)` when the whole trie is admitted.
    pub(crate) async fn trie_admitted(
        &self,
        root: Hash,
        supplied: &Supplied,
        local: &LocallyReadable,
    ) -> Result<bool, RevError> {
        let admitted = |h: &Hash| supplied.contains_key(h) || local.contains(h);
        let ok = entity_store::load_for_sync_walk(
            self.content_store.as_ref(),
            &Default::default(),
            |read| {
                let mut seen: HashSet<Hash> = HashSet::new();
                let mut stack = vec![root];
                while let Some(h) = stack.pop() {
                    if h.is_zero() || !seen.insert(h) {
                        continue;
                    }
                    if !admitted(&h) {
                        return false;
                    }
                    let Some(node) = trie::load_trie_node_with(read, h) else {
                        return false;
                    };
                    for entry in &node.data {
                        match entry {
                            trie::Entry::Bucket(b) => {
                                if b.iter().any(|(_, v)| !v.is_zero() && !admitted(v)) {
                                    return false;
                                }
                            }
                            trie::Entry::Link(child) => stack.push(*child),
                        }
                    }
                }
                true
            },
        )
        .await?;
        Ok(ok)
    }
}

/// [`RevisionHandler::locally_readable`]'s answer.
pub(crate) enum LocallyReadable {
    /// The peer's own act: everything held.
    All,
    Set(HashSet<Hash>),
}

impl LocallyReadable {
    pub(crate) fn contains(&self, h: &Hash) -> bool {
        match self {
            LocallyReadable::All => true,
            LocallyReadable::Set(s) => s.contains(h),
        }
    }
}
