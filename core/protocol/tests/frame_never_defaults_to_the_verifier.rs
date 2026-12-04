//! ⛔ **§5.5a / §PR-8 — A GRANTER'S FRAME IS NEVER DEFAULTED TO THE VERIFIER
//! `[MUST]`.**
//!
//! Each chain link's resource patterns canonicalize against **its own
//! granter's** `peer_id`. A bare `*` on a foreign-granted capability MUST canon
//! to `/{granter}/*`; framing it at the verifier instead canons it to
//! `/{verifier}/*`, where it passes attenuation and authorizes the verifier's
//! whole namespace. That is the V1′ authority escalation the whole cohort
//! shipped once.
//!
//! ⚠ **This gate exists because the escalation came back as a DEFAULT rather
//! than as a mistake.** Both framing sites in `verify.rs` read
//! `canonical_peer_id().unwrap_or_else(|| local_peer_id.to_string())`, three
//! lines under a comment forbidding exactly that. `entity-core-py` found the
//! same class at its own seat and routed the grep to both siblings
//! (`-08-b` §1): *"a site that resolves a presented capability's granter to
//! decide a **frame** rather than a signature is the same class, and it is the
//! only member we found that fails open."*
//!
//! ⚠ **AND IT IS A GREP, BECAUSE THE BEHAVIOUR IS NOT DRIVABLE TODAY.** Nothing
//! that reaches a frame can currently fail to derive: `canonical_peer_id`
//! answers `None` only for a `key_type` label outside {`ed25519`, `ed448`} or a
//! wrong-length key, and `verify_peer_data_sig` refuses the same set — so a
//! wire fixture that exercised the default would be refused one iteration later
//! for its signature instead, whatever the frame did. **A behavioural row would
//! print PASS either way.** What holds the hole closed is two functions in two
//! crates agreeing on a key set, and S-14's `ed25519-next` is a third key type,
//! already specified and unbuilt here: added to `KeyType` and to the verifier
//! but not to `PeerData::canonical_peer_id`, it opens this silently. So the
//! check is on the **shape of the code**, and it is written to fail loudly.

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
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Does this source default a *derived peer-id* to the local peer?
///
/// Deliberately crude and **over**-inclusive: any `canonical_peer_id` mention
/// with a `local_peer_id`/`local_pid`/`self.peer_id` default inside the next
/// few lines. A false positive costs one rewrite; a false negative costs the
/// rule.
fn defaults_a_frame_to_the_verifier(source: &str) -> usize {
    let lines: Vec<&str> = source.lines().collect();
    let mut hits = 0;
    for (i, line) in lines.iter().enumerate() {
        if !line.contains("canonical_peer_id") {
            continue;
        }
        let window = lines[i..lines.len().min(i + 4)].join(" ");
        let defaulted = window.contains("unwrap_or_else") || window.contains("unwrap_or(");
        let to_the_verifier = window.contains("local_peer_id")
            || window.contains("local_pid")
            || window.contains("self.peer_id");
        if defaulted && to_the_verifier {
            hits += 1;
        }
    }
    hits
}

#[test]
fn no_site_frames_a_granter_at_the_local_peer_by_default() {
    let root = repo_root();
    let mut files = Vec::new();
    for sub in ["core", "extensions", "bindings"] {
        collect_rs(&root.join(sub), &mut files);
    }
    assert!(
        files.len() > 100,
        "the scan found only {} files — it has gone blind, which prints \
         byte-identically to a clean sheet",
        files.len()
    );

    let mut offenders: Vec<String> = Vec::new();
    for f in &files {
        // A test fixture may legitimately assert the derivation panics or
        // defaults; this rule is about production framing decisions.
        if f.components().any(|c| c.as_os_str() == "tests") {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(f) else {
            continue;
        };
        let n = defaults_a_frame_to_the_verifier(&src);
        if n > 0 {
            offenders.push(format!("{} ({n} site(s))", f.display()));
        }
    }
    assert!(
        offenders.is_empty(),
        "⛔ §5.5a: a granter whose canonical peer_id does not derive MUST be a refusal, \
         never the local frame — a foreign-granted bare `*` framed at the verifier \
         authorizes the verifier's whole namespace. Offenders:\n  {}",
        offenders.join("\n  ")
    );
}

/// The positive control. A grep that has stopped matching passes silently, so
/// the detector is proved against the exact line this repo shipped.
#[test]
fn the_detector_matches_the_line_this_repo_shipped() {
    let shipped = r#"
                    let child_granter_peer_id = granter_identity
                        .canonical_peer_id()
                        .unwrap_or_else(|| local_peer_id.to_string());
    "#;
    assert_eq!(
        defaults_a_frame_to_the_verifier(shipped),
        1,
        "the detector must match the shape that was here"
    );

    let fixed = r#"
                    let child_granter_peer_id = granter_identity
                        .canonical_peer_id()
                        .ok_or(ProtocolError::Invalid("no frame".into()))?;
    "#;
    assert_eq!(
        defaults_a_frame_to_the_verifier(fixed),
        0,
        "and must not match the fail-closed form"
    );
}
