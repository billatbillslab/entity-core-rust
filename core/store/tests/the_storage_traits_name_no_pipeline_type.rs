//! ⛔ **The storage traits are the plug, and the write pipeline is above it**
//! (K-54 (b), `PLAN-2026-11-18-a` step 2).
//!
//! `LocationIndex` carried the pipeline's methods (`set_with_context`, the
//! carrying write, `keep_before_bind`, `merge_committed`, the context forms of
//! remove and CAS), each with a default that ran no hook. So every wrapper
//! index had to forward each one or silently drop a keeper, and a gate existed
//! only to make them (`carrying_write_delegation.rs`, deleted with this). The
//! methods are now [`entity_store::WritePipeline`]'s, required, and a backend
//! never implements it.
//!
//! Three rows, each with a floor so a scanner that stops seeing its shape
//! fails rather than reading clean:
//! - the two storage traits name no context, cascade or hook type;
//! - in production, only the dispatcher (`NotifyingLocationIndex`) and the
//!   named absence (`Unhooked`) implement the pipeline;
//! - no production code builds an `Unhooked`: a peer's write through one
//!   binds with every Phase-1 consumer skipped.
//!
//! "Production" is source outside `tests/` directories, outside files named
//! `tests.rs`, and above a file's first `#[cfg(test)]` module. ⚠ A test module
//! placed above production code in the same file would hide that code from the
//! last two rows.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name()
                .is_some_and(|n| n == "target" || n == ".git" || n == ".claude")
            {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The body of `pub trait <name>`, by brace depth.
fn trait_body(source: &str, name: &str) -> Option<String> {
    let at = source.find(&format!("pub trait {name}"))?;
    let after = &source[at..];
    let open = after.find('{')?;
    let mut depth = 0usize;
    for (i, c) in after[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(after[open..=open + i].to_string());
                }
            }
            _ => {}
        }
    }
    None
}

/// `src` without its test region: everything from the first `#[cfg(test)]`
/// that opens a module.
fn production_part(src: &str) -> &str {
    let lines: Vec<&str> = src.lines().collect();
    let mut offset = 0usize;
    for (i, line) in lines.iter().enumerate() {
        if line.trim() == "#[cfg(test)]"
            && lines[i + 1..]
                .iter()
                .take(3)
                .any(|l| l.trim_start().starts_with("mod ") || l.contains(" mod "))
        {
            return &src[..offset];
        }
        offset += line.len() + 1;
    }
    src
}

/// Every `.rs` file in the workspace, split into production and test source.
fn sources() -> Vec<(PathBuf, String, bool)> {
    let mut files = Vec::new();
    collect_rs(&repo_root(), &mut files);
    files
        .into_iter()
        .filter_map(|f| {
            let src = std::fs::read_to_string(&f).ok()?;
            let test_file = f.components().any(|c| c.as_os_str() == "tests")
                || f.file_name().is_some_and(|n| n == "tests.rs");
            Some((f, src, test_file))
        })
        .collect()
}

const PIPELINE_TYPES: &[&str] = &[
    "EmitContext",
    "ExecutionContext",
    "CascadeResult",
    "SyncTreeHook",
    "PreBindHook",
    "PreBindRelease",
    "PostMergeHook",
    "WritePipeline",
];

#[test]
fn the_storage_traits_name_no_pipeline_type() {
    let lib = std::fs::read_to_string(repo_root().join("core/store/src/lib.rs")).unwrap();
    for (name, floor) in [("LocationIndex", "fn set("), ("ContentStore", "fn put(")] {
        let body = trait_body(&lib, name).unwrap_or_else(|| panic!("`pub trait {name}` not found"));
        assert!(
            body.contains(floor),
            "{name}'s body has no `{floor}`: the matcher broke"
        );
        let named: Vec<&str> = PIPELINE_TYPES
            .iter()
            .copied()
            .filter(|t| body.contains(t))
            .collect();
        assert!(
            named.is_empty(),
            "`{name}` names {named:?}: a pipeline type on the storage trait is a method \
             every backend and wrapper must forward, or silently drop (K-54 (b))"
        );
    }
}

#[test]
fn in_production_only_the_dispatcher_and_unhooked_implement_the_pipeline() {
    let mut seen = Vec::new();
    for (f, src, test_file) in sources() {
        if test_file {
            continue;
        }
        let prod = production_part(&src);
        let mut rest = prod;
        while let Some(at) = rest.find("WritePipeline for ") {
            let after = &rest[at + "WritePipeline for ".len()..];
            let name: String = after
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            seen.push((name, f.display().to_string()));
            rest = after;
        }
    }
    let names: Vec<&str> = seen.iter().map(|(n, _)| n.as_str()).collect();
    assert!(
        names.contains(&"NotifyingLocationIndex") && names.contains(&"Unhooked"),
        "the scan did not see the two it must: {seen:?}"
    );
    let others: Vec<_> = seen
        .iter()
        .filter(|(n, _)| n != "NotifyingLocationIndex" && n != "Unhooked")
        .collect();
    assert!(
        others.is_empty(),
        "a production pipeline other than the dispatcher: {others:?}. A second one \
         is a second place the Phase-1 order and halting must hold"
    );
}

/// ⚠ **The handlers that default their pipeline to an `Unhooked` over THEIR
/// OWN INDEX** until the peer wires its own (`with_pipeline`). On a peer that
/// index IS the dispatcher, so an `Unhooked` over it runs the consumers (its
/// synchronous `set` is the awaited write polled once, step 5 (d2)) — the
/// hazard this gate exists for (a bare index, every consumer skipped) is not
/// what they build. The cost is quieter: an unwired construction's halts are
/// not reported. `PeerBuilder::build` wires every one.
///
/// Step 5 (d2) moved the list, and a deletion is the reason each time: the
/// synchronous roads' `Unhooked` (`identity/road.rs`, `role/helpers.rs`'s
/// `pipeline_on`) went with `Road::Sync`; the handlers whose unwired arm bound
/// through the synchronous index (`bind_unwired`, deleted) default to an
/// `Unhooked` over their own index instead (compute, discovery, history,
/// inbox, local-files, relay).
const OWN_INDEX_ROAD: &[&str] = &[
    "extensions/attestation/src/handler.rs",
    "extensions/capability/src/lib.rs",
    "extensions/compute/src/lib.rs",
    "extensions/discovery/src/handler.rs",
    "extensions/handler-ops/src/lib.rs",
    "extensions/history/src/lib.rs",
    "extensions/identity/src/handler.rs",
    "extensions/inbox/src/lib.rs",
    "extensions/local-files/src/handler.rs",
    "extensions/quorum/src/handler.rs",
    "extensions/registry/src/local_name.rs",
    "extensions/registry/src/log.rs",
    "extensions/registry/src/peer_issued.rs",
    "extensions/registry/src/registration.rs",
    "extensions/registry/src/resolver.rs",
    "extensions/relay/src/handler.rs",
    "extensions/role/src/handler.rs",
    "extensions/role/src/hook.rs",
];

/// The only argument an `OWN_INDEX_ROAD` construction may take.
const OWN_INDEX: &[&str] = &[
    "Unhooked::new(location_index.clone())",
    "Unhooked::new(self.location_index.clone())",
];

#[test]
fn no_production_code_builds_an_unhooked_index() {
    let mut in_tests = 0usize;
    let mut built = Vec::new();
    let mut own_index_road: Vec<&str> = Vec::new();
    for (f, src, test_file) in sources() {
        let path = f.display().to_string();
        let defining = path.ends_with("core/store/src/lib.rs");
        let (prod, test) = if test_file {
            ("", src.as_str())
        } else {
            let prod = production_part(&src);
            (prod, &src[prod.len()..])
        };
        let listed = OWN_INDEX_ROAD.iter().find(|l| path.ends_with(*l));
        for ctor in ["Unhooked::new(", "Unhooked::over("] {
            in_tests += test.matches(ctor).count();
            if defining {
                continue;
            }
            let all = prod.matches(ctor).count();
            let own: usize = OWN_INDEX.iter().map(|o| prod.matches(o).count()).sum();
            let own = if ctor == "Unhooked::new(" { own } else { 0 };
            match listed {
                Some(l) if all > 0 && all == own => own_index_road.push(l),
                _ if all > 0 => built.push(path.clone()),
                _ => {}
            }
        }
    }
    for l in OWN_INDEX_ROAD {
        assert!(
            own_index_road.contains(l),
            "{l} is listed as building an `Unhooked` over its own index and no longer \
             does: drop it from OWN_INDEX_ROAD (a stale entry is room for a new one)"
        );
    }
    assert!(
        in_tests >= 10,
        "the scan saw {in_tests} test constructions of `Unhooked`; it stopped seeing them"
    );
    assert!(
        built.is_empty(),
        "production code builds an `Unhooked` index: {built:?}. A peer's write through \
         it binds with every Phase-1 consumer skipped; a peer's pipeline is its \
         `NotifyingLocationIndex` (`PeerShared::pipeline`)"
    );
}
