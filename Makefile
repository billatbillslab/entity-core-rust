# Entity Core Rust — make + podman build convention.
#
# Host needs ONLY `make` + `podman` (no host Rust/cargo). The multistage
# Dockerfile carries the toolchain and compiles the release `entity` binary;
# the `toolchain` stage is reused for in-container tests.
IMAGE  := entity-core-rust
CARGO_CACHE := $(HOME)/.cache/cargo-entity-core-rust

# ----------------------------------------------------------------------------
# Source provenance stamped into the image (see the LABEL block in Dockerfile).
# A floating tag carries no identity, so a stale image is undetectable — which
# is exactly how a 2026-07-30 cross-impl run was served 36-hour-old code. These
# make the commit inside an image inspectable:
#     podman inspect --format '{{ index .Labels "org.entity.git.commit" }}' entity-core-rust
# A dirty tree stamps `<sha>-dirty` rather than claiming the bare commit.
# Kept separate from PODMAN_BUILD_CAPS so a caller injecting `--no-cache`
# through that variable (peer-manager does) composes rather than collides.
# ----------------------------------------------------------------------------
GIT_COMMIT := $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
GIT_DIRTY  := $(shell test -n "$$(git status --porcelain 2>/dev/null)" && echo true || echo false)
GIT_STAMP  := $(GIT_COMMIT)$(if $(filter true,$(GIT_DIRTY)),-dirty,)
PODMAN_BUILD_ARGS := --build-arg GIT_COMMIT=$(GIT_STAMP) --build-arg GIT_DIRTY=$(GIT_DIRTY)

# ============================================================================
# Podman resource caps — per-container ceilings so a build/run can't take the
# host down. Tune the COMMITTED defaults for THIS project; override per-machine
# WITHOUT editing this file via env vars or an untracked caps.local.mk.
#   Precedence (highest first):  env var  >  caps.local.mk  >  defaults below
#   CAP_SWAP == CAP_MEM  =>  zero swap: OOM-killed cleanly at the cap instead of
#   thrashing the host into a freeze.
# ============================================================================
-include caps.local.mk          # untracked per-machine overrides (gitignored)

# Defaults sized for this workspace: the heaviest target (`make test` — a clean
# `cargo test --release` compiling all crates + test binaries at -j12) peaks at
# ~2.5 GiB RSS; 4g is peak + ~60% headroom (protective without false-OOMing our
# own build). Re-measure if the workspace grows: container cgroup memory.peak.
CAP_MEM           ?= 4g         # hard memory ceiling per container
CAP_SWAP          ?= $(CAP_MEM) # keep == CAP_MEM (no swap); raise only deliberately
# `make godot` only. `godot 0.4`'s `codegen-full` is ONE rustc invocation that
# peaks at 4.44 GiB — more than every other crate in this workspace put together
# (2.12 GiB) — so it gets its own ceiling instead of forcing CAP_MEM to 8g for
# every `make test` on every machine. That asymmetry is exactly why
# `bindings/godot` is out of `default-members` and in this lane; see Cargo.toml.
GODOT_CAP_MEM     ?= 8g
CAP_PIDS          ?= 2048       # max procs/threads (RUN only) — stops fork bombs
CAP_CPUS          ?= 4          # CPU cores at runtime (RUN only; fractional ok)
CAP_CGROUP_PARENT ?=            # optional host slice to nest under, e.g. dev-heavy.slice

_cap_cgp := $(if $(strip $(CAP_CGROUP_PARENT)),--cgroup-parent=$(CAP_CGROUP_PARENT),)

# podman BUILD accepts --memory/--memory-swap/--cgroup-parent (NOT --cpus/--pids-limit)
PODMAN_BUILD_CAPS := --memory=$(CAP_MEM) --memory-swap=$(CAP_SWAP) $(_cap_cgp)
# podman RUN accepts the full set
PODMAN_RUN_CAPS   := --memory=$(CAP_MEM) --memory-swap=$(CAP_SWAP) \
                     --pids-limit=$(CAP_PIDS) --cpus=$(CAP_CPUS) $(_cap_cgp)

.PHONY: help build image toolchain test clippy clippy-wasm lint fmt check clean wasm godot probe-webkit wasm-test-image test-browser

.DEFAULT_GOAL := help

# ADR-0019 Tier-1 verbs: help build test lint fmt check clean (+ the repo's
# clippy/toolchain/wasm). lint is read-only (clippy + rustfmt --check); fmt
# writes (cargo fmt). Every recipe runs inside the pinned toolchain image.
help:
	@echo "entity-core-rust — make + podman (host needs only make + podman)"
	@echo
	@echo "  build    release build of the entity CLI in-container (alias: image)"
	@echo "  test     cargo test --release across the workspace"
	@echo "  lint     cargo clippy -D warnings + cargo fmt --check (read-only)"
	@echo "  fmt      cargo fmt (writes)"
	@echo "  check    lint + test + godot (the green gate)"
	@echo "  clean    remove the build + toolchain images"
	@echo "  clippy   clippy only · wasm   wasm32 cross-compile check"
	@echo "  clippy-wasm   clippy on wasm32 for the browser store backends (part of lint)"
	@echo "  test-browser  the store's browser-only tests in headless Firefox (part of check)"
	@echo "  godot    clippy + test bindings/godot + the sdk features only it enables"
	@echo "  probe-webkit  run a browser probe under WebKitGTK (PROBE=<file.html>)"

# Release build: compiles the `entity` CLI inside the container (Dockerfile
# builder stage) and produces the runtime image. Green on a bare box.
build:
	podman build $(PODMAN_BUILD_CAPS) $(PODMAN_BUILD_ARGS) -t $(IMAGE) .

# `image` alias keeps the older name working; `build` is the Tier-1 entry point.
image: build

# Toolchain-only image (rust + wasm32 target + clippy/rustfmt, no source).
toolchain:
	podman build $(PODMAN_BUILD_CAPS) --target toolchain -t $(IMAGE)-toolchain .

# In-container tests / lint against the bind-mounted source, with a persistent
# cargo registry cache so crates aren't re-fetched each run. CARGO_TARGET_DIR is
# redirected to a dedicated cache volume so cargo never writes into the repo's
# host-owned `target/` (the container runs as root; a host-uid-owned target/ from
# an earlier build would otherwise fail every write with Permission denied).
TARGET_CACHE := $(HOME)/.cache/cargo-target-entity-core-rust
define RUN_TOOLCHAIN
	mkdir -p $(CARGO_CACHE) $(TARGET_CACHE)
	podman run --rm $(PODMAN_RUN_CAPS) \
		-e CARGO_TARGET_DIR=/target \
		-v $(CURDIR):/work:Z \
		-v $(CARGO_CACHE):/usr/local/cargo/registry:Z \
		-v $(TARGET_CACHE):/target:Z \
		-w /work \
		$(IMAGE)-toolchain \
		sh -c '$(1)'
endef

# Same, with an explicit memory ceiling as $(1) — for the one lane whose peak is
# set by a dependency rather than by our own code (see GODOT_CAP_MEM).
define RUN_TOOLCHAIN_MEM
	mkdir -p $(CARGO_CACHE) $(TARGET_CACHE)
	podman run --rm --memory=$(1) --memory-swap=$(1) \
		--pids-limit=$(CAP_PIDS) --cpus=$(CAP_CPUS) $(_cap_cgp) \
		-e CARGO_TARGET_DIR=/target \
		-v $(CURDIR):/work:Z \
		-v $(CARGO_CACHE):/usr/local/cargo/registry:Z \
		-v $(TARGET_CACHE):/target:Z \
		-w /work \
		$(IMAGE)-toolchain \
		sh -c '$(2)'
endef

test: toolchain
	$(call RUN_TOOLCHAIN,cargo test --release)

clippy: toolchain
	$(call RUN_TOOLCHAIN,cargo clippy --all-targets -- -D warnings)

# Tier-1 lint = read-only static checks: clippy + rustfmt --check (absorbs the
# fmt-check that used to live under `fmt`, per ADR-0019).
lint: toolchain
	$(call RUN_TOOLCHAIN,cargo clippy --all-targets -- -D warnings && cargo fmt --check \
	  && cargo clippy --target wasm32-unknown-unknown $(WASM_STORE_CLIPPY) -- -D warnings \
	  && cargo clippy --target wasm32-unknown-unknown -p entity-store --features wasm-idb-persist --lib -- -D warnings \
	  && cargo clippy --target wasm32-unknown-unknown -p entity-store --features wasm-persist --lib -- -D warnings \
	  && cargo clippy --target wasm32-unknown-unknown -p entity-wasm-worker-host -- -D warnings)

# The worker host is wasm32-only, so the native clippy sees an empty crate: this
# lane is what denies `await_holding_refcell_ref` there (a `state.borrow()` held
# across an await panicked the worker on a concurrent `borrow_mut`). ⚠ The lint
# does not see an explicit `drop(st)`: scope the borrow in a block that yields
# the owning future, and await outside it.
#
# The browser store backends (`core/store/src/idb.rs`, `opfs.rs`) are
# `cfg(target_arch = "wasm32")` behind features nothing native turns on, so the
# native clippy above compiles neither and `make wasm` builds them without
# linting. This lane is the only thing that reads them for lint. Each browser
# store's feature is also linted ALONE: the lane above unifies all three, so a
# helper gated for one store (`js_error`) that the other does not build would
# pass it and fail a consumer that enables only one.
WASM_STORE_CLIPPY := -p entity-store --features wasm-idb-persist,wasm-persist,testing --lib --test idb_browser --test idb_worker_browser --test opfs_browser
clippy-wasm: toolchain
	$(call RUN_TOOLCHAIN,cargo clippy --target wasm32-unknown-unknown $(WASM_STORE_CLIPPY) -- -D warnings)

# Tier-1 fmt = autoformat (writes). Was `cargo fmt --check` (read-only) before
# ADR-0019 split the write-verb from the check; the --check now lives in lint.
fmt: toolchain
	$(call RUN_TOOLCHAIN,cargo fmt)

# ----------------------------------------------------------------------------
# bindings/godot — the one member outside `default-members` that a NATIVE lane
# has to cover
# ----------------------------------------------------------------------------
# `make test` / `make lint` run `default-members`, and `bindings/godot` is not in
# it: `godot 0.4`'s `codegen-full` is a single rustc peaking at 4.44 GiB, against
# 2.12 GiB for the whole rest of the workspace, so folding it in would force
# CAP_MEM to 8g for every `make test` everywhere. This lane is the trade — the
# same shape as `make wasm`, and stated at the Cargo.toml exclusion so the reason
# lives beside the exclusion rather than in a commit message.
#
# clippy AND test, because the default set gets both and a lane that only builds
# would silently drop the binding's lint coverage. Run it when you touch
# `core/*`, `bindings/sdk`, `bindings/shell` or the binding itself; `make check`
# runs it for you.
#
# `-p entity-sdk` rides along deliberately, and it is not padding. `entity-sdk`'s
# `identity` / `role` / `quorum` / `attestation` / `compute` features are off by
# default (wasm consumers pay for them in binary size) and `bindings/godot` is
# the only crate in the tree that turns them on. Selecting both packages puts
# them in ONE feature-unification group, so the sdk's test build gets those
# features and the **43 sdk tests gated behind them** run — measured: 216 in
# `make test`, 259 here. Drop the `-p entity-sdk` and those 43 are back to being
# reachable from no lane at all, which is the exact defect this whole
# arrangement exists to close.
godot: toolchain
	$(call RUN_TOOLCHAIN_MEM,$(GODOT_CAP_MEM),cargo clippy -p entity-core-godot --all-targets -- -D warnings && cargo test --release -p entity-core-godot -p entity-sdk)

# Tier-1 check = the green gate (lint + test + the godot lane).
check: lint test godot test-browser

# ----------------------------------------------------------------------------
# Per-feature gating sweep — the thing `test` and `clippy` structurally cannot
# see
# ----------------------------------------------------------------------------
# `cargo test`/`cargo clippy` over the workspace get CARGO'S FEATURE UNIFICATION:
# every feature any member enables is enabled for everyone. That is the right
# behaviour for the suite and it makes the suite BLIND to a mis-gated module —
# a `pub mod x;` missing the `#[cfg(feature = ...)]` its imports require builds
# fine, because something else in the workspace turned the feature on.
#
# A downstream consumer depending on `entity-peer` with `default-features =
# false` gets no such help, and that is exactly how it was found: `entity-peer`
# would not compile natively without `network` (network_link.rs), nor with
# `signaling` alone (a stray `network` gate on `carrier`), while `make test` sat
# at 1911·0F throughout. Reported by `entity-browser-rust`, whose build is that
# consumer.
#
# One feature at a time is the highest-signal check for this bug class: it
# isolates each gate against its own imports. Not in `check` — it is ~25 clippy
# runs — but run it when touching module gating, optional deps, or a `cfg`.
PEER_FEATURES := inbox network continuation subscription clock revision query history \
                 compute handlers conformance capability-handler attestation quorum \
                 identity role registry discovery relay signaling type-system content \
                 local-files websocket http-live tls13
features: toolchain
	$(call RUN_TOOLCHAIN,set -e; \
	  echo "--- no-default-features ---"; \
	  cargo clippy -p entity-peer --no-default-features -- -D warnings; \
	  for f in $(PEER_FEATURES); do \
	    echo "--- $$f ---"; \
	    cargo clippy -p entity-peer --no-default-features --features $$f -- -D warnings; \
	  done; \
	  echo "--- all-features ---"; \
	  cargo clippy -p entity-peer --all-features -- -D warnings)

# Tier-1 clean = remove the build artifacts (the runtime + toolchain images).
clean:
	-podman rmi $(IMAGE) $(IMAGE)-toolchain $(IMAGE)-wasm-test

# wasm32 cross-compile check. Canonical feature set per CLAUDE.md (excludes
# websocket — tokio-tungstenite doesn't compile for wasm32-unknown-unknown).
# Builds the `entity-peer` crate (core/peer), which carries these features.
# NOTE: the feature list lives in a variable so its commas are not parsed as
# $(call) argument separators (which would silently truncate it at the first comma).
# `signaling` and `network` are in the wasm lane as of S1 (2026-08-02): both
# extension crates are socket-free by construction, so the carrier half — key
# derivation, the §6.1 coordination messages, candidate selection — is portable
# and CI now holds it that way. What is NOT in this build is the TCP wiring in
# core/peer (`punch_establisher`, `srflx`, `reuseport`), each already gated
# `not(target_arch = "wasm32")` with its reason in place. That gap is the
# browser leg's actual remaining work, not a portability defect.
#
# The three `bindings/wasm-worker-*` crates build in the same invocation as of
# 2026-08-10. They are the browser leg — wasm32-only at their lib root
# (`#![cfg(target_arch = "wasm32")]`), so a native `make test` compiles them to
# an empty module and can never see a break in them. AGENTS.md asked for them
# to be added by hand "when touching the worker crates", which is a convention
# nothing enforces: a change to core/peer or the SDK can break the worker
# stack, and whoever makes that change is precisely the person not thinking
# about workers. CI now holds them instead. They take no feature flags — the
# feature list applies to `entity-peer` alone.
#
# ⛔ **`core/session` is named here EXPLICITLY, and that is the one row in this
# lane that carries an argument rather than a convention.** §4.0 makes `ecs`
# mandatory and has no classical-only fallback, and the stated reason is that it
# is *"the only one a browser peer can complete"* — so `wasm32-unknown-unknown`
# is the target that justifies the whole floor, not a nice-to-have. The cost is
# ours alone and was measured before the pin: `ml-kem` needs `getrandom` 0.4
# (feature `wasm_js`) beside our 0.2 (`js`), and the pair only builds because
# `core/session/Cargo.toml`'s target table renames them. keystone's codec is a
# `cdylib`, go is not wasm and py cannot be, so **this lane is the only place in
# the ecosystem where the mandatory channel meets the target that makes it
# mandatory** — our `CH-R1` to arch, and the row we offered to own. It will
# arrive transitively once `core/peer` carries the session, and it is named now
# so the coverage never depended on that happening.
#
# `entity-local-files` is named for its VOCABULARY (K-12, 2026-11-05): `types`
# and `domain_types` are cross-target so a browser host can speak `local/files`'
# nouns, while the handler half stays native, gated module by module in its
# lib.rs. Without this row nothing builds that half for wasm32 — the feature
# is not in WASM_FEATURES, since a wasm peer serves no `local/files` handler —
# and a native import slipped into `types.rs` would fail at the consumer.
WASM_FEATURES := inbox,continuation,subscription,clock,revision,query,history,compute,handlers,identity,role,registry,discovery,type-system,content,signaling,network
WASM_WORKER_CRATES := -p entity-wasm-worker-host -p entity-wasm-worker-proxy -p entity-wasm-worker-protocol
WASM_SESSION_CRATE := -p entity-session
WASM_VOCAB_CRATES := -p entity-local-files
wasm: toolchain
	$(call RUN_TOOLCHAIN,cargo build --target wasm32-unknown-unknown -p entity-peer --no-default-features --features $(WASM_FEATURES) $(WASM_WORKER_CRATES) $(WASM_SESSION_CRATE) $(WASM_VOCAB_CRATES))

# ----------------------------------------------------------------------------
# Browser-only tests — a real IndexedDB, in a real Firefox, in the image
# ----------------------------------------------------------------------------
# `core/store/tests/idb_browser.rs` is `#![cfg(all(target_arch = "wasm32",
# feature = "wasm-idb-persist"))]`, so `make test` compiles it to nothing: until
# this target the IDB backend's durability properties were checked by no gate.
# The `wasm-test` stage carries the runner (pinned to Cargo.lock's
# wasm-bindgen), Firefox ESR and geckodriver; the runner launches and kills its
# own driver, so no Selenium grid, host port or display is involved. Why not a
# grid: the Dockerfile's `wasm-test` comment. `--shm-size`: Firefox's content
# processes share memory through /dev/shm, and podman's default is 64 MiB.
BROWSER_TEST_CRATES := -p entity-store --features wasm-idb-persist,wasm-persist,testing --test idb_browser --test idb_worker_browser --test opfs_browser
# The SDK's own browser case (the "saved" barrier, `DESIGN-2026-11-16-b` §7 gate 8):
# a separate invocation, since `--features` names one package's set.
# `query_reload_browser`: a query after an IndexedDB reload answers what it did
# before (G-20c-2 F-2), so `query` is in the set; and a reload keeps none of the
# bodies its rebuild read (K-69, `a_reload_does_not_keep_the_bodies_its_rebuild_read`).
BROWSER_TEST_SDK := -p entity-sdk --no-default-features --features wasm-idb-persist,subscription,history,query --test idb_barrier_browser --test query_reload_browser
wasm-test-image:
	podman build $(PODMAN_BUILD_CAPS) --target wasm-test -t $(IMAGE)-wasm-test .

test-browser: wasm-test-image
	mkdir -p $(CARGO_CACHE) $(TARGET_CACHE)
	podman run --rm $(PODMAN_RUN_CAPS) --shm-size=1g \
		-e CARGO_TARGET_DIR=/target \
		-e CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
		-v $(CURDIR):/work:Z \
		-v $(CARGO_CACHE):/usr/local/cargo/registry:Z \
		-v $(TARGET_CACHE):/target:Z \
		-w /work \
		$(IMAGE)-wasm-test \
		sh -c 'cargo test --target wasm32-unknown-unknown $(BROWSER_TEST_CRATES) && cargo test --target wasm32-unknown-unknown $(BROWSER_TEST_SDK)'

# ----------------------------------------------------------------------------
# Browser probes — runtime facts a compile cannot establish
# ----------------------------------------------------------------------------
# WebKitGTK is `entity-browser-rust`'s Tauri desktop engine and was never
# measured; our RTC results are Firefox-only. Their AGENTS.md records the exact
# failure class ("green in Firefox/Selenium != works in WebKitGTK ... missing
# WorkerNavigator.storage bit us"), so this runs the probes against the engine
# that actually ships rather than the one that was convenient.
#
# Default probe is the load-bearing one: does WebRTC WORK here — construct, ICE,
# DTLS, and a delivered message — not merely "is the binding present". A missing
# channel transfer costs one main-thread hop; a missing RTCPeerConnection costs
# the whole substrate on that runtime.
PROBE ?= rtc-loopback-datachannel.html

probe-webkit:
	podman build $(PODMAN_BUILD_CAPS) -t $(IMAGE)-webkit-probe -f tools/browser-probes/Dockerfile.webkit tools/browser-probes
	podman run --rm $(PODMAN_RUN_CAPS) \
		-v $(CURDIR)/tools/browser-probes:/probes:ro,Z \
		$(IMAGE)-webkit-probe $(PROBE)
