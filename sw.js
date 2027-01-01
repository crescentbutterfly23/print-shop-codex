// Print Shop Codex (the locked copy): decrypts the codex in the browser.
// Every page, image and video piece is stored encrypted under d/<hashed name>. Requests for h/<path> come here: the file's
// name is worked out with the name key, fetched, decrypted with the AES key and returned as if the server had sent it.
// The keys come from the sign-in page (index.html), which makes them from the password and keeps them in IndexedDB.
// Written by build/lock.mjs; nothing secret lives in this file.
const SCOPE = self.registration.scope;               // where the locked copy is served
const H = SCOPE + "h/";
const DB = "print-shop-codex";
const enc = new TextEncoder();
let keys = null;

const TYPES = {
  html: "text/html; charset=utf-8", css: "text/css; charset=utf-8", js: "text/javascript; charset=utf-8",
  json: "application/json; charset=utf-8", txt: "text/plain; charset=utf-8", srt: "text/plain; charset=utf-8",
  vtt: "text/vtt; charset=utf-8", svg: "image/svg+xml", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg",
  webp: "image/webp", gif: "image/gif", pdf: "application/pdf", woff2: "font/woff2",
  m3u8: "application/vnd.apple.mpegurl", m4s: "video/iso.segment", mp4: "video/mp4", mp3: "audio/mpeg",
};

function idb(mode, fn) {
  return new Promise((ok, fail) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore("keys");
    r.onerror = () => fail(r.error);
    r.onsuccess = () => {
      const tx = r.result.transaction("keys", mode), q = fn(tx.objectStore("keys"));
      tx.oncomplete = () => ok(q && q.result);
      tx.onerror = () => fail(tx.error);
    };
  });
}
async function getKeys() {
  if (!keys) keys = (await idb("readonly", (s) => s.get("k"))) || null;
  if (keys && keys.exp < Date.now()) await signOut();
  return keys;
}
// what's already decrypted, only in memory: styles and scripts for as long as this worker runs, and the page somebody is pointing at for 30 seconds
const READY = new Map(); let held = 0;
function keep(id, item) { if (held > 6e6) { READY.clear(); held = 0; } READY.set(id, item); }
async function signOut() { keys = null; READY.clear(); held = 0; await idb("readwrite", (s) => s.delete("k")); }

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("message", (e) => { if (e.data === "keys-changed") { keys = null; READY.clear(); held = 0; } });
self.addEventListener("fetch", (e) => { if (e.request.url.startsWith(H)) e.respondWith(serve(e.request, e.clientId)); });

function toSignIn(req, url) {
  if (req.mode !== "navigate") return new Response("Signed out", { status: 401 });
  return Response.redirect(SCOPE + "?next=" + encodeURIComponent(decodeURIComponent(url.pathname.slice(new URL(H).pathname.length)) + url.search), 302);
}
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

// fetches one stored file and decrypts it
async function open(k, rel, version, ext) {
  const name = hex(await crypto.subtle.sign("HMAC", k.name, enc.encode(rel))).slice(0, 40);
  // pages are checked for a newer version every time. Styles and scripts carry their version in the address, so the browser may keep them; so do images and video
  const res = await fetch(SCOPE + "d/" + name + version, { cache: /^(html|js|css|json)$/.test(ext) && !version ? "no-cache" : "default" });
  if (!res.ok) return { res };
  const box = await res.arrayBuffer();
  try { return { res, body: await crypto.subtle.decrypt({ name: "AES-GCM", iv: box.slice(0, 12) }, k.enc, box.slice(12)) }; }
  catch (_) { return { res, bad: true }; }
}

async function serve(req, from) {
  const url = new URL(req.url);
  let rel = decodeURIComponent(url.pathname.slice(new URL(H).pathname.length));
  if (rel === "__signout") {                         // Sign out, in the side menu: other open codex tabs go to the password page too
    await signOut();
    for (const c of await self.clients.matchAll({ type: "window" })) if (c.frameType === "top-level" && c.url.startsWith(H) && c.id !== from) c.navigate(SCOPE + "?out").catch(() => {});
    return Response.redirect(SCOPE + "?out", 302);
  }
  const k = await getKeys();
  if (!k) return toSignIn(req, url);
  if (rel === "" || rel.endsWith("/")) rel += "index.html";
  const ext = (rel.match(/\.([a-z0-9]+)$/i) || ["", ""])[1].toLowerCase();
  // a page asked for ahead of the click (handbook.js), and styles and scripts, whose address changes with every version
  const version = /^\?[0-9a-f]{8}$/.test(url.search) && /^(js|css)$/.test(ext) ? url.search : "", ahead = req.headers.get("x-ahead"), id = rel + version, was = READY.get(id);
  if (was && !ahead && (version || Date.now() - was.at < 3e4)) { const got = await was.body; if (!version) READY.delete(id); if (got) return new Response(got, { headers: { "Content-Type": TYPES[ext] || "application/octet-stream", "Cache-Control": "no-store" } }); }
  if (ahead) {
    if (ext === "html" && !(was && Date.now() - was.at < 2e4)) keep(id, { at: Date.now(), body: open(k, rel, "", ext).then((r) => r.body || null, () => null) });
    return new Response(null, { status: 204 });
  }
  const { res, body, bad } = await open(k, rel, version, ext);
  if (!res.ok) {
    return new Response('<!doctype html><meta charset="utf-8"><title>Not found</title><p style="font-family:sans-serif;padding:2rem">'
      + 'This page isn\'t in the codex. <a href="' + H + '">Go to the start</a>.</p>', { status: 404, headers: { "Content-Type": TYPES.html } });
  }
  if (bad) { await signOut(); return toSignIn(req, url); }   // the password was changed since this device signed in
  if (version) { held += body.byteLength; keep(id, { at: Date.now(), body }); }
  const headers = { "Content-Type": TYPES[ext] || "application/octet-stream", "Cache-Control": "no-store", "Accept-Ranges": "bytes" };
  const range = /^bytes=(\d*)-(\d*)$/.exec(req.headers.get("range") || "");
  if (range && (range[1] || range[2])) {             // Safari asks for media in byte ranges
    const size = body.byteLength;
    let a = range[1] ? +range[1] : size - +range[2], b = range[1] && range[2] ? Math.min(+range[2], size - 1) : size - 1;
    if (a < 0) a = 0;
    if (a >= size) return new Response(null, { status: 416, headers: { "Content-Range": "bytes */" + size } });
    return new Response(body.slice(a, b + 1), { status: 206, headers: { ...headers, "Content-Range": `bytes ${a}-${b}/${size}` } });
  }
  return new Response(body, { headers });
}
