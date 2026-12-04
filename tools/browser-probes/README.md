# Browser runtime probes

Runtime facts about the browser platform that a **compile cannot establish**. This directory
exists because of the S1 lesson: `web-sys` exposing a binding proves nothing about runtime
availability — bindings compile whether or not the API exists in the scope you need it in.

Each probe is a self-contained HTML file with no dependencies beyond a browser. They report
via `dump()` to stdout, which needs one pref, so run them against a throwaway profile:

```bash
PROFILE=$(mktemp -d)
printf 'user_pref("browser.dom.window.dump.enabled", true);\n' > "$PROFILE/user.js"
firefox --headless --no-remote --profile "$PROFILE" \
    "file://$PWD/tools/browser-probes/rtc-worker-scope.html" 2>&1 \
  | sed -n '/===PROBE-BEGIN===/,/===PROBE-END===/p'
```

Substitute `rtc-datachannel-transfer.html` (and `PROBE2`) for the second probe.

| Probe | Question it answers |
|---|---|
| `rtc-worker-scope.html` | Is `RTCPeerConnection` constructible in a dedicated Worker? |
| `rtc-datachannel-transfer.html` | Can a live `RTCDataChannel` be transferred into a Worker? |
| `idb-worker-durability.html` (+ `.worker.js`) | Does IndexedDB work in a dedicated Worker; does a Worker terminated mid-transaction leave a three-store transaction whole or absent; what does a commit cost at each `durability`; what quota is reported? |
| `idb-upgrade-and-boot.html` | What a v1 → v2 schema upgrade costs on a 220 MiB profile — scanning every record vs copying an existing index first — whether a second connection holds it, and boot with small bodies inline vs read by key |
| `hash-at-boot.html` (+ `hash-at-boot/`) | What re-hashing the resident small bodies costs at boot, in wasm, with the real `entity-hash` — at the shipping profile and with `sha2` speed-tuned |

Results and what they mean for the WebRTC transport (S3) are summarised in the engine-coverage
table below. (The full 2026-08-02 measurement report is internal dev history and is not part of
the published tree.)

**These are engine-specific by nature.** A result is only claimed for the engine and version it
was measured on — record both. Firefox and Chromium can and do differ here.

## Engine coverage — what is measured, and what is not

The browser leg targets browsers on Android / Linux / Windows / macOS, which is three engines:
**Blink** (Chrome, Edge, Android WebView, WebView2), **Gecko** (Firefox, incl. Android), and
**WebKit** (Safari/macOS, WKWebView, and **WebKitGTK** — the Tauri Linux WebView).

| Runtime | Engine | Probed? |
|---|---|---|
| Firefox 144.0.2 headless | Gecko | ✅ both probes, 2026-08-02 |
| Chrome / Edge / Android | Blink | ❌ not measured |
| Safari / macOS | WebKit | ❌ not measurable in a Linux container — needs a Mac |
| **WebKitGTK 2.50.6 (Debian bookworm / Tauri)** | WebKit | ⛔ **measured 2026-08-03 — NO WebRTC** |

**WebKitGTK result:** `RTCPeerConnection` is **undefined** — absent from the build, not disabled. Secure
context, all WebRTC settings accepted, full GStreamer `webrtcbin` + `libnice` stack installed, and both
RTC-related `WebKitFeature` toggles enabled; still undefined. `MessagePort` **is** available, so the brokered
`MessageChannel` path works there — it is the WebRTC substrate itself that is missing. Four false-negative
explanations were eliminated before the result was recorded: a secure-context refusal (the probe is served over
`http://127.0.0.1`, not `file://`), a missing settings knob (`enable-webrtc` / `enable-media-stream` /
`enable-mock-capture-devices` were all set and all accepted), a missing GStreamer backend (rebuilt with
`gstreamer1.0-plugins-{base,good,bad}`, `gstreamer1.0-nice`, `libnice10` — no change), and a disabled
experimental feature (the `WebKitFeature` list carries no `PeerConnection` master toggle at all). Peripheral
tuning knobs surviving while the constructor is absent is the signature of the feature being compiled out.
(The full 2026-08-03 write-up is internal dev history and is not part of the published tree.) This is a claim about
**that build**, not about WebKitGTK generally and emphatically not about Apple's WebKit.

**WebKitGTK is in scope, deliberately** (`entity-browser-rust`, 2026-08-03). It is not a hypothetical
port: `make tauri-run` is that repo's live desktop path. Their `AGENTS.md` records the exact failure
class these probes exist for — *"green in Firefox/Selenium ≠ works in WebKitGTK (Tauri Linux lags
Apple WebKit by years; missing `WorkerNavigator.storage` bit us)"* — a **Worker API**, green
everywhere else, absent there. `rtc-datachannel-transfer.html` measures a Worker API. Do not read the
Firefox result as covering it.

**The load-bearing question there is not transfer.** A brokered `MessageChannel` fallback already
covers a missing transfer (`core/peer/src/transport.rs::connection_from_port`). Nothing covers
`RTCPeerConnection` being absent or broken, so `rtc-worker-scope.html`'s companion question — does it
construct and complete a DTLS handshake on the main thread at all — is the one to answer first.

**Reporting channel.** The probes emit via both `dump()` (Firefox, pref-gated) and `console.log`
(everything else), so one file serves every engine. `make probe-webkit` runs any of them under
WebKitGTK in a container; `PROBE=<file.html>` selects which.

## `idb-worker-durability` — measured 2026-11-16

Needs an http origin (it loads its worker by URL). WebKitGTK: `make probe-webkit PROBE="idb-worker-durability.html 180"`;
mount a **real-disk** directory at `/root/.local/share`, or the timings measure a tmpfs. Firefox and Chromium: serve
the directory on `127.0.0.1` and open the page headless with a profile on a real disk.

| | Firefox 153.7 ESR | Chrome 153 | WebKitGTK 2.50 (Tauri) |
|---|---|---|---|
| IndexedDB in a dedicated Worker | ✅ | ✅ | ✅ |
| `durability` attribute honoured | ✅ | ✅ | ✅ |
| 40 one-operation commits, relaxed / strict (ms, total) | 5 / 35 | 3.9 / 21.4 | 24 / 59 |
| 40 operations in one strict commit (ms) | 1 | 2.5 | 3 |
| strict commit after a 32 MiB relaxed backlog (ms) | 0 | 0.6 | 2 |
| Worker terminated mid-transaction, 6 delays | all-or-nothing, reopen ✅ | all-or-nothing, reopen ✅ | all-or-nothing, reopen ✅ |
| `navigator.storage` (page / worker) | ✅ / ✅, quota 10 GiB | ✅ / ✅, quota 10 GiB | **absent / absent** |

One machine (NVMe, btrfs); Firefox and WebKit coarsen `performance.now()` to 1 ms, so read the totals. A slower disk
costs more per strict commit, which is what grouping operations into one commit is for. A **terminated worker** is
not a **killed browser process**: the engines commit outside the worker, so this says nothing about power loss or a
process kill. WebKitGTK exposing no `navigator.storage` means neither `persist()` nor a quota is observable there.

## `idb-upgrade-and-boot` — measured 2026-11-16

20 000 × 1 KiB plus 100 × 2 MiB records, on a page, profiles on a real disk.

| | Firefox 153.7 ESR | Chrome 153 | WebKitGTK 2.50 |
|---|---|---|---|
| upgrade, cursor over every record inside `onupgradeneeded` | 40.6 s | 1.1 s | 9.7 s |
| upgrade, index read before, written inside | 0.23 s | 0.43 s | 0.63 s |
| a second connection that closes on `versionchange` | ≤ 1 ms | 0 ms | 0 ms |
| boot, small bodies inline in the index / read by key | 185–281 / 426–508 ms | 277 / 493 ms | 291 / 697 ms |

An upgrade transaction is exclusive and blocks every other open connection: a page that does not close on
`versionchange` blocks it indefinitely. Attach a transaction's `oncomplete` in the same task that creates it — this
probe's first cut awaited one transaction before watching a second and hung on every engine.

## `hash-at-boot` — measured 2026-11-16

The one probe here with a wasm half: `hash-at-boot/` is its own workspace (never a member) calling `Hash::compute`.
Build both variants in the wasm-test image, then serve this directory on `127.0.0.1` (WebKitGTK:
`make probe-webkit PROBE="hash-at-boot.html 120"`):

```bash
podman run --rm -v $PWD:/work:Z -w /work/tools/browser-probes/hash-at-boot localhost/entity-core-rust-wasm-test \
  sh -c 'for p in release:z sha2fast:fast; do prof=${p%%:*}; v=${p##*:}; \
    cargo build --target wasm32-unknown-unknown --profile $prof && \
    wasm-bindgen --target web --out-dir pkg-$v target/wasm32-unknown-unknown/$prof/hash_at_boot_probe.wasm; done'
```

ms to hash ~20 MiB, best of three, no `wasm-opt`:

| | Firefox 144 | Chrome 153 | WebKitGTK 2.50 |
|---|---|---|---|
| 20 000 × 1 KiB, `sha2` at `"z"` (the shipping profile as it was) | 86 | 84 | 89 |
| 20 000 × 1 KiB, `sha2` at 2 | 45 | 43 | 48 |
| 320 × 64 KiB, `sha2` at 2 | 39 | 37 | 41 |

One machine. Body count barely matters; bytes do (~450–540 MiB/s tuned, ~220–250 untuned). The per-entity ECF
wrapper costs ~10 % at 1 KiB.
