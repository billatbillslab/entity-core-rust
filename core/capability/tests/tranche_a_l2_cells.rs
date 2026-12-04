//! ⭐ **Tranche A — the 28 L2 `check_path_permission` scope cells, both arms.**
//!
//! Arch `ROUTING-2026-10-02-b` §2, relayed to this seat by `entity-core-go`'s
//! `ROUTING-2026-10-02-d` §3: the six **L2** families from keystone's
//! `tools/scope-cell-table.py` (@ `entity-core-keystone` `dev` `b7987aa1`) —
//! `L2-HAN-{IN,GX}`·5+5, `L2-OPE-{IN,GX}`·4+4, `L2-RES-{IN,GX}`·5+5 = **28
//! cells**. A/B/D green is the CP-16 trigger; this file is rust's A.
//!
//! # Why both arms, and what a "cell" is
//!
//! A cell is one (dimension × polarity × operand-shape) coordinate of §5.4's
//! matcher as `check_path_permission` (§6.8 ROW 2 / §6.3) reaches it. **Every
//! cell ships two arms** — the input whose disposition discriminates a wrong
//! reading, and a control that fails if the first arm passed vacuously.
//!
//! ⛔ **A one-armed scope cell is worth close to nothing, and that is not a
//! style preference.** A deny arm alone is satisfied by an implementation that
//! denies everything — including one whose include dimension is simply broken —
//! and an allow arm alone is satisfied by one that authorizes everything. Scope
//! bugs in this tree have been *fail-open in one direction while the other
//! direction's test stayed green*: `0.8.2.21`'s unmatchable-exclude fail-open
//! and the `peers` exclude asymmetry were both of exactly that shape.
//!
//! # The operand facts these cells are built on, MEASURED not assumed
//!
//! Each was read out of `canonicalize` / `matches_pattern` before the table was
//! finalized, because several are counter-intuitive and a table built on a
//! guess measures the guess:
//!
//! | operand | behaviour in a PATH scope | consequence |
//! |---|---|---|
//! | `*` | canonicalizes to `/{local}/*` | ⚠ **peer-scoped, NOT universal** |
//! | `/*/interior` | interior peer-wildcard, **one segment** | reaches any peer's `interior`; does **not** reach `/{p}/x/interior` |
//! | `trailing/*` | literal segment-prefix | the subtree below it |
//! | `*/secret` | canonicalizes to `/never-match` | the `0.8.2.21` sentinel; in an **exclude** it excludes *everything* |
//!
//! ⛔ **The `/*/interior` row is a CORRECTION, and the mistake is worth keeping
//! because it is the F40 trap run backwards.** This table was first written
//! asserting `/*/interior` is a literal that matches no real path — on the
//! strength of §5.2's id-scope grammar, which says in terms: *"id-scope MUST
//! NOT apply the §5.4 path transforms: no leading-`/` universal-scope reading,
//! **no `/*/` interior peer-wildcard**, no peer-relative qualification."* Two
//! arms went red against the implementation, and the implementation was right:
//! that sentence is scoped to **id-scope**, and §5.4's own `matches_pattern`
//! pseudocode defines the interior peer-wildcard for **path**-scope explicitly
//! (*"if pattern starts with `/*/` … recurse on the sub-path"*).
//!
//! F40 is the defect of applying the path matcher to an id scope; reading the
//! id scope's prohibitions as the path matcher's is the same confusion in the
//! other direction, and it fails **closed** rather than open, which is why no
//! existing row would have caught it. The cells now assert the real §5.4
//! semantics and the arms sit on both of its edges: *any peer* (an
//! implementation that carried the prohibition across denies it) and *exactly
//! one segment* (an implementation treating `/*/` as a prefix or substring
//! test allows `/{p}/x/interior`).
//!
//! ⚠ **The id-scope `*` is universal and the path-scope `*` is not**, because
//! `matches_id_scope` does no canonicalization at all (§5.2: *"an id dimension
//! canonicalized is a conformance defect"*). `L2-OPE-IN-bareS` is the cell that
//! pins that asymmetry, and it is the one a seat that routed `operations`
//! through the path matcher fails.
//!
//! ⚠ **There is no NEVER_MATCH operand in the OPE family and that is correct,
//! not an omission.** The sentinel is produced by `canonicalize`, which the id
//! matcher never calls, so an id scope has no unmatchable value to fail closed
//! on. Keystone's table agrees — the OPE families carry four operands, not five.
//!
//! # Arm count
//!
//! 28 cells × 2 arms = **56 arms**. `entity-core-go` reports 28 cells / **49
//! arms** for the same families. The difference is construction, not
//! disposition: seven cells are structurally one-sided (an unmatchable include
//! can never allow; an unmatchable or universal exclude can never allow), and
//! this file gives each of those a control arm built from a *neighbouring
//! grant* — same input, one operand changed — rather than dropping the arm. The
//! control is what proves the refusal came from the operand under test and not
//! from somewhere else in the grant. No cell here asserts a disposition go does
//! not also assert.

use entity_capability::{
    check_path_permission, CapabilityToken, GrantEntry, Granter, IdScope, PathScope,
};
use entity_hash::Hash;

/// The local peer — every frame in this file is local-granter, so PR-8's
/// two-frame rule is held constant and the cells measure the matcher alone.
const L: &str = "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe";
/// A second, real, canonical peer-id. ⚠ **Not a fabricated placeholder** —
/// under `0.8.3.21` a made-up Base58 string is not a peer-id at the path gate,
/// and a cell built on one measures the peer-id check instead of the scope.
const O: &str = "2K65KvwBGvMDsRmByBz5Y8RGaTGptacSR5ourZKjqrcAyf";

fn p(s: &str) -> String {
    s.replace("{L}", L).replace("{O}", O)
}

fn vs(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| p(s)).collect()
}

/// Both peers' namespaces, so a cell measuring one dimension is never denied
/// by another.
fn wide() -> PathScope {
    PathScope::new(vs(&["/{L}/*", "/{O}/*"]))
}

fn token(grant: GrantEntry) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: vec![grant],
        granter: Granter::Single(Hash::from_bytes(&[0u8; 33]).unwrap()),
        grantee: Hash::from_bytes(&[0u8; 33]).unwrap(),
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

/// One measured arm: a grant, the three inputs, and the disposition §5.4
/// requires.
struct Arm {
    grant: GrantEntry,
    operation: String,
    path: String,
    handler_pattern: String,
    expect: bool,
    /// What a wrong reading would answer here — the reason this arm exists.
    why: &'static str,
}

/// Defaults every cell overrides exactly one dimension of.
fn arm(expect: bool, why: &'static str) -> Arm {
    Arm {
        grant: GrantEntry {
            readable: true,
            handlers: wide(),
            resources: wide(),
            operations: IdScope::all(),
            peers: None,
            constraints: None,
            allowances: None,
        },
        operation: "get".into(),
        path: p("/{L}/app/doc"),
        handler_pattern: p("/{L}/system/tree"),
        expect,
        why,
    }
}

impl Arm {
    fn handlers(mut self, include: &[&str], exclude: &[&str]) -> Self {
        self.grant.handlers = PathScope::with_exclude(vs(include), vs(exclude));
        self
    }
    fn resources(mut self, include: &[&str], exclude: &[&str]) -> Self {
        self.grant.resources = PathScope::with_exclude(vs(include), vs(exclude));
        self
    }
    fn operations(mut self, include: &[&str], exclude: &[&str]) -> Self {
        self.grant.operations = IdScope {
            include: vs(include),
            exclude: vs(exclude),
        };
        self
    }
    fn hp(mut self, v: &str) -> Self {
        self.handler_pattern = p(v);
        self
    }
    fn at(mut self, v: &str) -> Self {
        self.path = p(v);
        self
    }
    fn op(mut self, v: &str) -> Self {
        self.operation = v.to_string();
        self
    }

    fn run(&self) -> bool {
        check_path_permission(
            &self.operation,
            &self.path,
            &token(self.grant.clone()),
            &self.handler_pattern,
            L,
            // granter == local: PR-8's granter frame held constant. A cell that
            // moved it would be measuring the frame, which is a different axis
            // (and not one of Tranche A's).
            L,
        )
    }
}

struct Cell {
    id: &'static str,
    arms: [Arm; 2],
}

fn cells() -> Vec<Cell> {
    vec![
        // ---------------------------------------------------------------
        // L2-HAN — the `handlers` dimension; the subject is `handler_pattern`.
        // ---------------------------------------------------------------
        Cell {
            id: "L2-HAN-IN-concrete",
            arms: [
                arm(true, "the concrete include covers exactly its own path")
                    .handlers(&["/{L}/system/tree"], &[]),
                arm(false, "and nothing else — a sibling handler is not covered")
                    .handlers(&["/{L}/system/tree"], &[])
                    .hp("/{L}/system/other"),
            ],
        },
        Cell {
            id: "L2-HAN-IN-trailingS",
            arms: [
                arm(
                    true,
                    "`trailing/*` is a literal segment-prefix and matches below it",
                )
                .handlers(&["/{L}/system/*"], &[]),
                arm(false, "and does not reach a sibling prefix")
                    .handlers(&["/{L}/system/*"], &[])
                    .hp("/{L}/app/doc"),
            ],
        },
        Cell {
            id: "L2-HAN-IN-Sinterior",
            arms: [
                arm(
                    true,
                    "⚠ DISCRIMINATING: `/*/interior` IS an interior peer-wildcard in \
                     a PATH scope (§5.4 `matches_pattern`: `if pattern starts with \
                     \"/*/\" … recurse on the sub-path`), so it reaches ANY peer's \
                     `interior` — including one the grant never names. A seat that \
                     carried §5.2's id-scope prohibition over to the path matcher \
                     DENIES this",
                )
                .handlers(&["/*/interior"], &[])
                .hp("/{O}/interior"),
                arm(
                    false,
                    "⚠ DISCRIMINATING, the other edge: the wildcard consumes EXACTLY \
                     the peer segment and then matches the remainder exactly — it is \
                     not a prefix. `/{L}/x/interior` recurses to \
                     `matches_pattern(\"x/interior\", \"interior\")`, which is not an \
                     exact match. A seat implementing `/*/` as `contains` or as a \
                     suffix test ALLOWS this",
                )
                .handlers(&["/*/interior"], &[])
                .hp("/{L}/x/interior"),
            ],
        },
        Cell {
            id: "L2-HAN-IN-bareS",
            arms: [
                arm(
                    true,
                    "bare `*` canonicalizes to `/{local}/*` and covers the local peer",
                )
                .handlers(&["*"], &[]),
                arm(
                    false,
                    "⚠ DISCRIMINATING: and covers NOTHING outside it. §5.4 has `no \
                     leading-/ universal-scope reading`, so a bare `*` in a PATH \
                     scope is peer-scoped. An implementation treating it as universal \
                     ALLOWS this and hands a local grant authority over a foreign \
                     namespace",
                )
                .handlers(&["*"], &[])
                .hp("/{O}/system/tree"),
            ],
        },
        Cell {
            id: "L2-HAN-IN-NEVER_MATCH",
            arms: [
                arm(
                    false,
                    "an unmatchable include covers nothing — fail-closed, which is \
                     the direction 0.8.2.20 argued and got right",
                )
                .handlers(&["*/secret"], &[]),
                arm(
                    true,
                    "control: the same input under a matchable include is allowed, so \
                     the refusal above is the sentinel and not the subject",
                )
                .handlers(&["/{L}/*"], &[]),
            ],
        },
        Cell {
            id: "L2-HAN-GX-concrete",
            arms: [
                arm(false, "a concrete exclude removes exactly its own path")
                    .handlers(&["/{L}/*", "/{O}/*"], &["/{L}/system/tree"]),
                arm(true, "and leaves its siblings in the grant")
                    .handlers(&["/{L}/*", "/{O}/*"], &["/{L}/system/tree"])
                    .hp("/{L}/system/other"),
            ],
        },
        Cell {
            id: "L2-HAN-GX-trailingS",
            arms: [
                arm(
                    false,
                    "`trailing/*` in an exclude removes the whole subtree",
                )
                .handlers(&["/{L}/*", "/{O}/*"], &["/{L}/system/*"]),
                arm(true, "and nothing outside it")
                    .handlers(&["/{L}/*", "/{O}/*"], &["/{L}/system/*"])
                    .hp("/{L}/app/doc"),
            ],
        },
        Cell {
            id: "L2-HAN-GX-Sinterior",
            arms: [
                arm(
                    false,
                    "an interior peer-wildcard in an EXCLUDE carves `interior` out of \
                     every peer at once — the exclude side of the same recursion",
                )
                .handlers(&["/{L}/*", "/{O}/*"], &["/*/interior"])
                .hp("/{L}/interior"),
                arm(
                    true,
                    "⚠ DISCRIMINATING: and carves out ONLY the exact remainder. A \
                     deeper path merely containing the segment survives, so a seat \
                     implementing `/*/` as a prefix or substring test DENIES this and \
                     silently narrows the grant",
                )
                .handlers(&["/{L}/*", "/{O}/*"], &["/*/interior"])
                .hp("/{L}/x/interior"),
            ],
        },
        Cell {
            id: "L2-HAN-GX-bareS",
            arms: [
                arm(
                    false,
                    "a bare `*` exclude removes the local peer's namespace",
                )
                .handlers(&["/{L}/*", "/{O}/*"], &["*"]),
                arm(
                    true,
                    "⚠ DISCRIMINATING: and only the local one — the same peer-scoping \
                     as the include side. A universal reading DENIES this and voids a \
                     grant over the other peer entirely",
                )
                .handlers(&["/{L}/*", "/{O}/*"], &["*"])
                .hp("/{O}/system/tree"),
            ],
        },
        Cell {
            id: "L2-HAN-GX-NEVER_MATCH",
            arms: [
                arm(
                    false,
                    "⛔ 0.8.2.21: AN UNMATCHABLE EXCLUDE EXCLUDES EVERYTHING. The \
                     sentinel is fail-closed in an exclude and fail-open if you let \
                     it carve out nothing — the grant would come out silently WIDER \
                     than its author wrote, with no error anywhere",
                )
                .handlers(&["/{L}/*", "/{O}/*"], &["*/secret"]),
                arm(
                    true,
                    "control: a MATCHABLE exclude that does not catch this subject \
                     allows it — so the refusal above is the sentinel arm and not the \
                     exclude list merely being non-empty",
                )
                .handlers(&["/{L}/*", "/{O}/*"], &["/{L}/nothing-here"]),
            ],
        },
        // ---------------------------------------------------------------
        // L2-OPE — the `operations` dimension; an ID scope, never canonicalized.
        // ---------------------------------------------------------------
        Cell {
            id: "L2-OPE-IN-literal",
            arms: [
                arm(true, "a literal operation include admits its own name")
                    .operations(&["get"], &[]),
                arm(false, "and no other")
                    .operations(&["get"], &[])
                    .op("put"),
            ],
        },
        Cell {
            id: "L2-OPE-IN-trailingS",
            arms: [
                arm(
                    true,
                    "`trailing/*` is a prefix match on the id, same shape as the path form",
                )
                .operations(&["tree/*"], &[])
                .op("tree/read"),
                arm(false, "and does not reach a different prefix")
                    .operations(&["tree/*"], &[])
                    .op("query/read"),
            ],
        },
        Cell {
            id: "L2-OPE-IN-bareS",
            arms: [
                arm(
                    true,
                    "⚠ DISCRIMINATING: a bare `*` in an ID scope IS universal, unlike \
                     the path-scope `*` two families up. §5.2: `an id dimension \
                     canonicalized is a conformance defect`. A seat that routed \
                     `operations` through the path matcher turns this into \
                     `/{local}/*` and DENIES a plain operation name",
                )
                .operations(&["*"], &[]),
                arm(
                    false,
                    "control: the dimension is live — a narrow include still refuses",
                )
                .operations(&["get"], &[])
                .op("put"),
            ],
        },
        Cell {
            id: "L2-OPE-IN-path-formstring",
            arms: [
                arm(
                    false,
                    "a path-form string in an id include is just a string, and it is \
                     not the operation name",
                )
                .operations(&["/{L}/system/tree"], &[]),
                arm(
                    true,
                    "⚠ DISCRIMINATING: and it matches an operation spelled identically, \
                     by LITERAL equality. A seat applying path semantics here would \
                     canonicalize one side and miss",
                )
                .operations(&["/{L}/system/tree"], &[])
                .op(&p("/{L}/system/tree")),
            ],
        },
        Cell {
            id: "L2-OPE-GX-literal",
            arms: [
                arm(false, "a literal id exclude removes its own name")
                    .operations(&["*"], &["get"]),
                arm(true, "and leaves the rest")
                    .operations(&["*"], &["get"])
                    .op("put"),
            ],
        },
        Cell {
            id: "L2-OPE-GX-trailingS",
            arms: [
                arm(false, "`trailing/*` in an id exclude removes the prefix")
                    .operations(&["*"], &["tree/*"])
                    .op("tree/read"),
                arm(true, "and nothing outside it")
                    .operations(&["*"], &["tree/*"])
                    .op("query/read"),
            ],
        },
        Cell {
            id: "L2-OPE-GX-bareS",
            arms: [
                arm(
                    false,
                    "a bare `*` id exclude removes everything — it is universal here",
                )
                .operations(&["*"], &["*"]),
                arm(
                    true,
                    "control: a narrow exclude leaves the operation, so the refusal \
                     above is the `*` and not the exclude list being non-empty",
                )
                .operations(&["*"], &["put"]),
            ],
        },
        Cell {
            id: "L2-OPE-GX-path-formstring",
            arms: [
                arm(
                    false,
                    "a path-form string in an id exclude removes an operation spelled \
                     identically — literal equality again",
                )
                .operations(&["*"], &["/{L}/system/tree"])
                .op(&p("/{L}/system/tree")),
                arm(true, "and touches nothing else").operations(&["*"], &["/{L}/system/tree"]),
            ],
        },
        // ---------------------------------------------------------------
        // L2-RES — the `resources` dimension; the subject is the dispatch path.
        //
        // ⚠ Every subject here is CONCRETE on purpose. A subject containing `*`
        // routes to `path_scope_admits_subject`'s pattern arm (§6.3 / 0.8.2.22
        // J3), which answers a different question — *is every path this could
        // name in the scope?* — and is a separate axis from Tranche A's.
        // ---------------------------------------------------------------
        Cell {
            id: "L2-RES-IN-concrete",
            arms: [
                arm(true, "the concrete include covers exactly its own path")
                    .resources(&["/{L}/app/doc"], &[]),
                arm(false, "and not a sibling")
                    .resources(&["/{L}/app/doc"], &[])
                    .at("/{L}/app/other"),
            ],
        },
        Cell {
            id: "L2-RES-IN-trailingS",
            arms: [
                arm(true, "`trailing/*` covers the subtree").resources(&["/{L}/app/*"], &[]),
                arm(false, "and not a sibling subtree")
                    .resources(&["/{L}/app/*"], &[])
                    .at("/{L}/system/tree"),
            ],
        },
        Cell {
            id: "L2-RES-IN-Sinterior",
            arms: [
                arm(
                    true,
                    "⚠ DISCRIMINATING: the resource dimension runs the SAME §5.4 path \
                     matcher, so an interior peer-wildcard reaches any peer's \
                     `interior` here too. The two path dimensions must not diverge — \
                     a seat that special-cased one of them fails exactly one of these \
                     families",
                )
                .resources(&["/*/interior"], &[])
                .at("/{O}/interior"),
                arm(
                    false,
                    "⚠ DISCRIMINATING: and the wildcard is one segment, not a prefix \
                     — a deeper path is not covered",
                )
                .resources(&["/*/interior"], &[])
                .at("/{L}/x/interior"),
            ],
        },
        Cell {
            id: "L2-RES-IN-bareS",
            arms: [
                arm(true, "bare `*` covers the local peer's namespace").resources(&["*"], &[]),
                arm(
                    false,
                    "⚠ DISCRIMINATING: and nothing outside it — the resource dimension \
                     peer-scopes a bare `*` exactly as the handler dimension does",
                )
                .resources(&["*"], &[])
                .at("/{O}/app/doc"),
            ],
        },
        Cell {
            id: "L2-RES-IN-NEVER_MATCH",
            arms: [
                arm(false, "an unmatchable resource include covers nothing")
                    .resources(&["*/secret"], &[]),
                arm(true, "control: a matchable one covers this subject")
                    .resources(&["/{L}/*"], &[]),
            ],
        },
        Cell {
            id: "L2-RES-GX-concrete",
            arms: [
                arm(false, "a concrete resource exclude removes its own path")
                    .resources(&["/{L}/*", "/{O}/*"], &["/{L}/app/doc"]),
                arm(true, "and leaves its siblings")
                    .resources(&["/{L}/*", "/{O}/*"], &["/{L}/app/doc"])
                    .at("/{L}/app/other"),
            ],
        },
        Cell {
            id: "L2-RES-GX-trailingS",
            arms: [
                arm(
                    false,
                    "`trailing/*` in a resource exclude removes the subtree",
                )
                .resources(&["/{L}/*", "/{O}/*"], &["/{L}/app/*"]),
                arm(true, "and nothing outside it")
                    .resources(&["/{L}/*", "/{O}/*"], &["/{L}/app/*"])
                    .at("/{L}/system/tree"),
            ],
        },
        Cell {
            id: "L2-RES-GX-Sinterior",
            arms: [
                arm(
                    false,
                    "the interior peer-wildcard excludes `interior` under every peer",
                )
                .resources(&["/{L}/*", "/{O}/*"], &["/*/interior"])
                .at("/{L}/interior"),
                arm(
                    true,
                    "⚠ DISCRIMINATING: and nothing deeper — one segment, not a prefix",
                )
                .resources(&["/{L}/*", "/{O}/*"], &["/*/interior"])
                .at("/{L}/x/interior"),
            ],
        },
        Cell {
            id: "L2-RES-GX-bareS",
            arms: [
                arm(
                    false,
                    "a bare `*` resource exclude removes the local namespace",
                )
                .resources(&["/{L}/*", "/{O}/*"], &["*"]),
                arm(true, "⚠ DISCRIMINATING: and only the local one")
                    .resources(&["/{L}/*", "/{O}/*"], &["*"])
                    .at("/{O}/app/doc"),
            ],
        },
        Cell {
            id: "L2-RES-GX-NEVER_MATCH",
            arms: [
                arm(
                    false,
                    "⛔ 0.8.2.21 at the FOURTH site — this one is ours, not the \
                     spec's. §6.3's resources arm open-coded `matches_scope`'s body \
                     without the sentinel arm, so an unmatchable resource exclude \
                     carved out nothing HERE even after the three §5.2 sites were \
                     fixed — and this check is SOLE enforcement when `resource` is \
                     absent",
                )
                .resources(&["/{L}/*", "/{O}/*"], &["*/secret"]),
                arm(
                    true,
                    "control: a matchable exclude that misses this subject allows it",
                )
                .resources(&["/{L}/*", "/{O}/*"], &["/{L}/nothing-here"]),
            ],
        },
    ]
}

/// Drive all 28 cells, both arms, and report **every** divergence at once.
///
/// ⚠ Collected rather than `assert!`ed one at a time on purpose: a scope
/// matcher that is wrong is usually wrong in a family, and failing on the
/// first arm turns one run into N runs and hides whether the defect is one
/// operand or one dimension. That shape is what makes a cross-impl table
/// worth running at all.
#[test]
fn tranche_a_all_28_l2_cells_both_arms() {
    let cells = cells();
    assert_eq!(
        cells.len(),
        28,
        "Tranche A is 28 L2 cells (keystone scope-cell-table.py @ b7987aa1): \
         HAN 5+5, OPE 4+4, RES 5+5"
    );

    let mut failures: Vec<String> = Vec::new();
    let mut arms = 0usize;
    for cell in &cells {
        for (i, a) in cell.arms.iter().enumerate() {
            arms += 1;
            let got = a.run();
            if got != a.expect {
                failures.push(format!(
                    "\n  {} arm {}: expected {}, got {}\n    operation={:?}\n    \
                     path={:?}\n    handler_pattern={:?}\n    handlers={:?}/{:?}\n    \
                     operations={:?}/{:?}\n    resources={:?}/{:?}\n    why: {}",
                    cell.id,
                    i,
                    a.expect,
                    got,
                    a.operation,
                    a.path,
                    a.handler_pattern,
                    a.grant.handlers.include,
                    a.grant.handlers.exclude,
                    a.grant.operations.include,
                    a.grant.operations.exclude,
                    a.grant.resources.include,
                    a.grant.resources.exclude,
                    a.why,
                ));
            }
        }
    }
    assert_eq!(arms, 56, "28 cells x 2 arms");
    assert!(
        failures.is_empty(),
        "Tranche A: {} of {} arms diverge from §5.4:{}",
        failures.len(),
        arms,
        failures.join("")
    );
}

/// Every cell id in this file is one keystone names, and all 28 are present.
///
/// ⛔ **A coverage claim nothing checks is the claim that rots.** Renaming a
/// cell or quietly dropping one leaves 27 green cells and a report that says
/// "Tranche A driven" — which is exactly the shape of a control that lies.
#[test]
fn the_cell_ids_are_keystones_and_none_is_missing() {
    const EXPECTED: &[&str] = &[
        "L2-HAN-IN-concrete",
        "L2-HAN-IN-trailingS",
        "L2-HAN-IN-Sinterior",
        "L2-HAN-IN-bareS",
        "L2-HAN-IN-NEVER_MATCH",
        "L2-HAN-GX-concrete",
        "L2-HAN-GX-trailingS",
        "L2-HAN-GX-Sinterior",
        "L2-HAN-GX-bareS",
        "L2-HAN-GX-NEVER_MATCH",
        "L2-OPE-IN-literal",
        "L2-OPE-IN-trailingS",
        "L2-OPE-IN-bareS",
        "L2-OPE-IN-path-formstring",
        "L2-OPE-GX-literal",
        "L2-OPE-GX-trailingS",
        "L2-OPE-GX-bareS",
        "L2-OPE-GX-path-formstring",
        "L2-RES-IN-concrete",
        "L2-RES-IN-trailingS",
        "L2-RES-IN-Sinterior",
        "L2-RES-IN-bareS",
        "L2-RES-IN-NEVER_MATCH",
        "L2-RES-GX-concrete",
        "L2-RES-GX-trailingS",
        "L2-RES-GX-Sinterior",
        "L2-RES-GX-bareS",
        "L2-RES-GX-NEVER_MATCH",
    ];
    let got: Vec<&str> = cells().iter().map(|c| c.id).collect();
    assert_eq!(
        got, EXPECTED,
        "the cell set must be keystone's L2 families, in order and complete"
    );
}
