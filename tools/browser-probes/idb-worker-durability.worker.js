// The worker half of idb-worker-durability.html. Plain JS on purpose: this
// measures the ENGINE (IndexedDB in a dedicated worker, what a commit costs at
// each durability), not our store — `core/store/tests/idb_worker_browser.rs`
// runs our store there. Every message is `[kind, payload]`.
"use strict";

const STORES = ["entities", "headers", "locations"];

function req(r) {
  return new Promise((ok, err) => {
    r.onsuccess = () => ok(r.result);
    r.onerror = () => err(r.error);
  });
}

function done(tx) {
  return new Promise((ok, err) => {
    tx.oncomplete = () => ok();
    tx.onabort = () => err(tx.error || new Error("aborted"));
    tx.onerror = () => {};
  });
}

function open(name) {
  const r = indexedDB.open(name, 1);
  r.onupgradeneeded = () => {
    for (const s of STORES) r.result.createObjectStore(s);
  };
  return req(r);
}

// One operation = one transaction over all three stores: the design's shape.
function txOver(db, durability) {
  return durability === "none"
    ? db.transaction(STORES, "readwrite")
    : db.transaction(STORES, "readwrite", { durability });
}

function putOne(tx, key, bytes) {
  tx.objectStore("entities").put(bytes, key);
  tx.objectStore("headers").put({ size: bytes.byteLength }, key);
  tx.objectStore("locations").put(key, "/p/" + key);
}

function stats(ms) {
  const s = ms.slice().sort((a, b) => a - b);
  const q = (p) => s[Math.min(s.length - 1, Math.floor(p * s.length))];
  // The total is the number to read where the engine coarsens its clock
  // (WebKit: 1 ms), since a per-commit median of 0 says only "under 1 ms".
  const total = s.reduce((a, b) => a + b, 0);
  return `median=${q(0.5).toFixed(2)} p95=${q(0.95).toFixed(2)} max=${s[s.length - 1].toFixed(2)} total_of_${s.length}=${total.toFixed(1)}`;
}

async function measure(prefix) {
  const r = [];
  r.push(`worker.scope=${self.constructor.name}`);
  r.push(`worker.typeof_indexedDB=${typeof indexedDB}`);
  r.push(`worker.typeof_navigator_storage=${typeof (self.navigator && navigator.storage)}`);
  if (self.navigator && navigator.storage && navigator.storage.estimate) {
    try {
      const e = await navigator.storage.estimate();
      r.push(`worker.quota_bytes=${e.quota} worker.usage_bytes=${e.usage}`);
    } catch (e) { r.push(`worker.estimate=THREW:${e.name}`); }
  }
  if (typeof indexedDB === "undefined") return r;

  const db = await open(prefix + "-timing");

  // Does the engine honour the option, or silently drop it?
  {
    const tx = txOver(db, "strict");
    r.push(`worker.tx_durability_attr=${"durability" in tx ? tx.durability : "ABSENT"}`);
    putOne(tx, "probe", new Uint8Array(16));
    await done(tx);
  }

  // Round trip, small and large (a 2 MiB body is the chunk ceiling).
  for (const size of [1024, 2 * 1024 * 1024]) {
    const bytes = new Uint8Array(size);
    for (let i = 0; i < size; i += 4096) bytes[i] = i & 0xff;
    const key = "rt-" + size;
    const tx = txOver(db, "relaxed");
    putOne(tx, key, bytes);
    await done(tx);
    const got = await req(db.transaction(["entities"]).objectStore("entities").get(key));
    const same = got && got.byteLength === size && got[4096] === bytes[4096];
    r.push(`worker.round_trip_${size}=${same ? "OK" : "MISMATCH"}`);
  }

  // q2: one small operation per transaction, 40 of them, at each durability.
  for (const d of ["none", "relaxed", "strict"]) {
    const ms = [];
    for (let i = 0; i < 40; i++) {
      const t0 = performance.now();
      const tx = txOver(db, d);
      putOne(tx, `${d}-${i}`, new Uint8Array(256));
      await done(tx);
      ms.push(performance.now() - t0);
    }
    r.push(`worker.commit_ms.${d}: ${stats(ms)}`);
  }

  // Group commit: 40 operations in ONE strict transaction.
  {
    const t0 = performance.now();
    const tx = txOver(db, "strict");
    for (let i = 0; i < 40; i++) putOne(tx, `group-${i}`, new Uint8Array(256));
    await done(tx);
    r.push(`worker.group40_strict_ms=${(performance.now() - t0).toFixed(2)}`);
  }

  // WebKit's strict is a full WAL checkpoint: does its cost grow with what is
  // pending? 32 MiB relaxed first, then one small strict commit.
  {
    for (let b = 0; b < 16; b++) {
      const tx = txOver(db, "relaxed");
      putOne(tx, `backlog-${b}`, new Uint8Array(2 * 1024 * 1024));
      await done(tx);
    }
    const t0 = performance.now();
    const tx = txOver(db, "strict");
    putOne(tx, "after-backlog", new Uint8Array(256));
    await done(tx);
    r.push(`worker.strict_after_32MiB_backlog_ms=${(performance.now() - t0).toFixed(2)}`);
  }
  db.close();
  return r;
}

// Kill-mid-transaction: start a big three-store transaction and say so; the page
// terminates us. Nothing awaits `complete` — that is the point.
async function startDoomed(name, n) {
  const db = await open(name);
  const tx = txOver(db, "relaxed");
  for (let i = 0; i < n; i++) putOne(tx, `k-${i}`, new Uint8Array(64 * 1024));
  postMessage(["doomed-started", null]);
}

// After a kill: open again, and count each store. All-or-nothing means the three
// counts are equal and are either 0 or n.
async function inspect(name) {
  const t0 = performance.now();
  const db = await open(name);
  const tx = db.transaction(STORES);
  const counts = [];
  for (const s of STORES) counts.push(await req(tx.objectStore(s).count()));
  db.close();
  return { counts, open_ms: performance.now() - t0 };
}

self.onmessage = async (ev) => {
  const [kind, arg] = ev.data;
  try {
    if (kind === "measure") postMessage(["measured", await measure(arg)]);
    else if (kind === "doomed") await startDoomed(arg.name, arg.n);
    else if (kind === "inspect") postMessage(["inspected", await inspect(arg)]);
  } catch (e) {
    postMessage(["error", `${kind}: ${e && e.name}: ${e && e.message}`]);
  }
};
