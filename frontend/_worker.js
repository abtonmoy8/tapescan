// TapeScan edge worker (fresh build): same-origin /api + /img proxy so
// phones only talk to www.tapescan.online, which loads reliably.
const BUILD = "20261225q";
const API = "https://YOUR-WORKER.workers.dev";
const IMG_HOSTS = new Set(["static.okx.com", "nft.taperelay.com"]);

const sig = ms => { try { return AbortSignal.timeout(ms); } catch { return undefined; } };
const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
});

async function proxyApi(req, url) {
  const headers = new Headers(req.headers);
  headers.delete("host"); headers.delete("accept-encoding");
  const init = { method: req.method, headers, signal: sig(20000), redirect: "manual" };
  if (req.method !== "GET" && req.method !== "HEAD") init.body = await req.arrayBuffer();
  try {
    const r = await fetch(API + url.pathname + url.search, init);
    const h = new Headers(r.headers);
    h.delete("access-control-allow-origin"); h.delete("content-encoding"); h.delete("content-length");
    const sc = r.headers.get("set-cookie"); if (sc) h.set("set-cookie", sc);
    return new Response(r.body, { status: r.status, headers: h });
  } catch {
    return json({ ok: false, error: "API slow — retry" }, 504);
  }
}

async function proxyImg(url, ctx) {
  const u = url.searchParams.get("u") || "";
  let host = "";
  try { host = new URL(u).hostname; } catch {}
  if (!IMG_HOSTS.has(host)) return new Response("bad image host", { status: 400 });

  const cache = caches.default;
  const key = new Request(url.toString(), { method: "GET" });
  const hit = await cache.match(key);
  if (hit) return hit;

  let upstream;
  try {
    upstream = await fetch(u, {
      signal: sig(9000),
      cf: { cacheTtl: 604800, cacheEverything: true },
      headers: { "User-Agent": "Mozilla/5.0 TapeScan image proxy" },
    });
    if (!upstream.ok) throw new Error("img " + upstream.status);
    if (!(upstream.headers.get("content-type") || "").startsWith("image/")) throw new Error("not image");
  } catch {
    return new Response("image unavailable", { status: 502, headers: { "Cache-Control": "no-store" } });
  }
  const res = new Response(upstream.body, {
    status: 200,
    headers: {
      "Content-Type": upstream.headers.get("content-type") || "image/webp",
      "Cache-Control": "public, max-age=604800, immutable",
    },
  });
  ctx.waitUntil(cache.put(key, res.clone()));
  return res;
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (url.pathname === "/api/version") return json({ ok: true, build: BUILD });
    if (url.pathname.startsWith("/api/")) return proxyApi(req, url);
    if (url.pathname === "/img") return proxyImg(url, ctx);
    if (url.pathname === "/rpc" && req.method === "POST") {
      const body = await req.arrayBuffer();
      for (const u of ["https://bsc-dataseed.binance.org", "https://bsc-rpc.publicnode.com"]) {
        try {
          const r = await fetch(u, { method: "POST", headers: { "Content-Type": "application/json" }, body, signal: sig(12000) });
          if (r.ok) return new Response(r.body, { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
        } catch {}
      }
      return json({ jsonrpc: "2.0", id: 1, error: { message: "RPC slow" } }, 504);
    }
    const res = await env.ASSETS.fetch(req);
    const h = new Headers(res.headers);
    h.set("Referrer-Policy", "no-referrer");
    h.set("X-Content-Type-Options", "nosniff");
    h.set("X-Frame-Options", "DENY");
    h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    h.set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://bsc-rpc.publicnode.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
    if (url.pathname === "/" || url.pathname === "/index.html") {
      h.set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
      h.set("X-TapeScan-Build", BUILD);
    }
    return new Response(res.body, { status: res.status, headers: h });
  },
};
