// TapeSob backend API — Cloudflare Worker + D1 (free tier).
// Accounts, saved wallet, public chat rooms.
// No secrets in code. Bind D1 as `DB` (see wrangler.toml).

const ROOMS = ["general", "miner-help", "creator", "beginner", "bangladesh"];
const SESSION_DAYS = 30;
const PBKDF2_ITERATIONS = 100000;

const enc = new TextEncoder();

function hex(bytes) {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function unhex(s) {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}
function randomHex(nBytes) {
  return hex(crypto.getRandomValues(new Uint8Array(nBytes)));
}
async function sha256Hex(text) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}
async function hashPassword(password, saltHex) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: unhex(saltHex), iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    key,
    256
  );
  return hex(bits);
}
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function corsHeaders(request, env) {
  const allowed = (env.ALLOWED_ORIGINS || "*").split(",").map((s) => s.trim());
  const origin = request.headers.get("Origin") || "";
  const allowOrigin = allowed.includes("*") ? "*" : allowed.includes(origin) ? origin : allowed[0];
  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}
function json(request, env, status, data) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...corsHeaders(request, env) },
  });
}
const fail = (req, env, status, error) => json(req, env, status, { ok: false, error });

async function readBody(request) {
  try {
    const body = await request.json();
    return body && typeof body === "object" ? body : null;
  } catch {
    return null;
  }
}
function publicUser(u) {
  return { id: u.id, name: u.name, username: u.username, wallet: u.wallet || null, avatar: u.avatar || null, createdAt: u.created_at };
}

async function createSession(env, userId) {
  const token = randomHex(32);
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)"
  )
    .bind(await sha256Hex(token), userId, now + SESSION_DAYS * 86400000, now)
    .run();
  return token;
}

async function authUser(request, env) {
  const header = request.headers.get("Authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  if (!token) return null;
  const session = await env.DB.prepare(
    "SELECT user_id, expires_at FROM sessions WHERE token_hash = ?"
  )
    .bind(await sha256Hex(token))
    .first();
  if (!session || session.expires_at < Date.now()) return null;
  return env.DB.prepare("SELECT id, name, username, wallet, avatar, created_at FROM users WHERE id = ?")
    .bind(session.user_id)
    .first();
}

async function register(request, env) {
  const body = await readBody(request);
  if (!body) return fail(request, env, 400, "Invalid JSON body.");
  const name = String(body.name || "").trim();
  const username = String(body.username || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (name.length < 1 || name.length > 50) return fail(request, env, 400, "Name must be 1-50 characters.");
  if (!/^[a-z0-9_]{3,20}$/.test(username))
    return fail(request, env, 400, "Username must be 3-20 characters: a-z, 0-9, underscore.");
  if (password.length < 8 || password.length > 128)
    return fail(request, env, 400, "Password must be 8-128 characters.");

  const existing = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(username).first();
  if (existing) return fail(request, env, 409, "Username already taken.");

  const salt = randomHex(16);
  const user = {
    id: crypto.randomUUID(),
    name,
    username,
    password_hash: await hashPassword(password, salt),
    salt,
    wallet: null,
    created_at: Date.now(),
  };
  try {
    await env.DB.prepare(
      "INSERT INTO users (id, name, username, password_hash, salt, wallet, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
      .bind(user.id, user.name, user.username, user.password_hash, user.salt, user.wallet, user.created_at)
      .run();
  } catch {
    return fail(request, env, 409, "Username already taken.");
  }
  const token = await createSession(env, user.id);
  return json(request, env, 201, { ok: true, token, user: publicUser(user) });
}

async function login(request, env) {
  const body = await readBody(request);
  if (!body) return fail(request, env, 400, "Invalid JSON body.");
  const username = String(body.username || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (!username || !password) return fail(request, env, 400, "Username and password are required.");
  const user = await env.DB.prepare(
    "SELECT id, name, username, password_hash, salt, wallet, avatar, created_at FROM users WHERE username = ?"
  )
    .bind(username)
    .first();
  if (!user) return fail(request, env, 401, "Wrong username or password.");
  const hash = await hashPassword(password, user.salt);
  if (!timingSafeEqual(hash, user.password_hash))
    return fail(request, env, 401, "Wrong username or password.");
  const token = await createSession(env, user.id);
  return json(request, env, 200, { ok: true, token, user: publicUser(user) });
}

async function me(request, env) {
  const user = await authUser(request, env);
  if (!user) return fail(request, env, 401, "Login required.");
  return json(request, env, 200, { ok: true, user: publicUser(user) });
}

async function saveWallet(request, env) {
  const user = await authUser(request, env);
  if (!user) return fail(request, env, 401, "Login required.");
  const body = await readBody(request);
  if (!body) return fail(request, env, 400, "Invalid JSON body.");
  const wallet = String(body.wallet || "").trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(wallet))
    return fail(request, env, 400, "Wallet must be a valid 0x address (42 characters).");
  await env.DB.prepare("UPDATE users SET wallet = ? WHERE id = ?").bind(wallet, user.id).run();
  return json(request, env, 200, { ok: true, user: publicUser({ ...user, wallet }) });
}

async function saveAvatar(request, env) {
  const user = await authUser(request, env);
  if (!user) return fail(request, env, 401, "Login required.");
  const body = await readBody(request);
  const avatar = String((body && body.avatar) || "");
  if (!/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(avatar) || avatar.length > 60000)
    return fail(request, env, 400, "Picture must be a small JPG/PNG image.");
  await env.DB.prepare("UPDATE users SET avatar = ? WHERE id = ?").bind(avatar, user.id).run();
  return json(request, env, 200, { ok: true, user: publicUser({ ...user, avatar }) });
}
async function getChat(request, env, room) {
  const url = new URL(request.url);
  let limit = parseInt(url.searchParams.get("limit") || "50", 10);
  if (!Number.isFinite(limit) || limit < 1) limit = 50;
  limit = Math.min(limit, 100);
  const { results } = await env.DB.prepare(
    "SELECT messages.id, room, messages.username, messages.name, body, messages.created_at, users.avatar AS avatar FROM messages LEFT JOIN users ON users.id = messages.user_id WHERE room = ? ORDER BY messages.created_at DESC LIMIT ?"
  )
    .bind(room, limit)
    .all();
  const messages = (results || []).reverse().map((m) => ({
    id: m.id,
    room: m.room,
    username: m.username,
    name: m.name,
    body: m.body,
    createdAt: m.created_at, avatar: m.avatar || null,
  }));
  return json(request, env, 200, { ok: true, room, messages });
}

async function postChat(request, env, room) {
  const user = await authUser(request, env);
  if (!user) return fail(request, env, 401, "Login required to send a message.");
  const body = await readBody(request);
  if (!body) return fail(request, env, 400, "Invalid JSON body.");
  const text = String(body.body || body.message || "").trim();
  if (text.length < 1 || text.length > 500)
    return fail(request, env, 400, "Message must be 1-500 characters.");
  const msg = {
    id: crypto.randomUUID(),
    room,
    user_id: user.id,
    username: user.username,
    name: user.name,
    body: text,
    created_at: Date.now(),
  };
  await env.DB.prepare(
    "INSERT INTO messages (id, room, user_id, username, name, body, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
  )
    .bind(msg.id, msg.room, msg.user_id, msg.username, msg.name, msg.body, msg.created_at)
    .run();
  return json(request, env, 201, {
    ok: true,
    message: { id: msg.id, room, username: msg.username, name: msg.name, body: msg.body, createdAt: msg.created_at },
  });
}

async function searchUsers(request, env) {
  const q = (new URL(request.url).searchParams.get("q") || "").trim().toLowerCase().replace(/^@/, "");
  if (q.length < 1 || q.length > 30) return fail(request, env, 400, "Write a username to search.");
  const { results } = await env.DB.prepare(
    "SELECT name, username, wallet, avatar, created_at FROM users WHERE username LIKE ? OR lower(name) LIKE ? ORDER BY (username = ?) DESC, username LIMIT 20"
  ).bind("%" + q + "%", "%" + q + "%", q).all();
  return json(request, env, 200, { ok: true, users: (results || []).map((u) => ({ name: u.name, username: u.username, wallet: u.wallet || null, avatar: u.avatar || null, createdAt: u.created_at })) });
}
async function dmUser(env, username) {
  return env.DB.prepare("SELECT id, name, username, wallet, avatar, created_at FROM users WHERE username = ?").bind(username).first();
}
async function getDm(request, env, username) {
  const user = await authUser(request, env);
  if (!user) return fail(request, env, 401, "Login required.");
  const other = await dmUser(env, username);
  if (!other) return fail(request, env, 404, "User not found.");
  const { results } = await env.DB.prepare(
    "SELECT id, from_username, to_username, body, created_at FROM dm_messages WHERE (from_user_id=? AND to_user_id=?) OR (from_user_id=? AND to_user_id=?) ORDER BY created_at DESC LIMIT 100"
  ).bind(user.id, other.id, other.id, user.id).all();
  return json(request, env, 200, { ok: true, with: publicUser(other), messages: (results || []).reverse().map((m) => ({ id: m.id, from: m.from_username, to: m.to_username, body: m.body, createdAt: m.created_at })) });
}
async function postDm(request, env, username) {
  const user = await authUser(request, env);
  if (!user) return fail(request, env, 401, "Login required to send a message.");
  const other = await dmUser(env, username);
  if (!other) return fail(request, env, 404, "User not found.");
  if (other.id === user.id) return fail(request, env, 400, "You cannot message yourself.");
  const body = await readBody(request);
  const text = String((body && (body.body || body.message)) || "").trim();
  if (text.length < 1 || text.length > 500) return fail(request, env, 400, "Message must be 1-500 characters.");
  const msg = { id: crypto.randomUUID(), created_at: Date.now() };
  await env.DB.prepare(
    "INSERT INTO dm_messages (id, from_user_id, to_user_id, from_username, to_username, body, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
  ).bind(msg.id, user.id, other.id, user.username, other.username, text, msg.created_at).run();
  return json(request, env, 201, { ok: true, message: { id: msg.id, from: user.username, to: other.username, body: text, createdAt: msg.created_at } });
}


// ---------- NFT data (TapeCode-Test1 on X Layer + circuit NFTs) ----------
const TCT1_CONTRACT = "0x0e91460D6823C711643e650A9a4C0cc21DE41614";
const RARITY_EN = { "传奇": "Legendary", "史诗": "Epic", "稀有": "Rare", "普通": "Common", "神话": "Mythic", "传说": "Legendary" };
function rarityEn(v) { return RARITY_EN[v] || (v && /^[\x00-\x7F]+$/.test(v) ? v : ""); }
function nftRow(r) {
  const attrs = Array.isArray(r.attributes) ? r.attributes : [];
  const pick = (names) => { const a = attrs.find((x) => names.includes(x.traitType)); return a ? String(a.value) : null; };
  return {
    tokenId: String(r.tokenId),
    nftId: r.nftId != null ? String(r.nftId) : null,
    owner: r.owner || null,
    name: r.name || ("TapeCode-Test1 #" + r.tokenId),
    image: r.image || null,
    rarity: rarityEn(r.avatar || pick(["稀有等级"]) || ""),
    listed: !!r.listed,
    askPrice: r.askPrice != null ? String(r.askPrice) : (r.price != null ? String(r.price) : null),
    currency: r.currency || "OKB",
    bestOffer: r.bestOffer != null ? String(r.bestOffer) : null,
    nand: pick(["NAND (N)"]),
    latch: pick(["LATCH (L)"]),
    netlistSize: pick(["Netlist Size (N+L)"]),
    chain: "X Layer",
    collection: "TapeCode-Test1",
  };
}
async function fetchJson(url, ms) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms || 12000);
  try {
    const r = await fetch(url, { headers: { "User-Agent": "Mozilla/5.0 TapeSob" }, signal: ctrl.signal });
    if (!r.ok) return null;
    return await r.json();
  } catch { return null; } finally { clearTimeout(t); }
}
// NFT thumbnails: full art is a ~475KB taperelay PNG; OKX CDN serves a
// ~40KB WebP list thumb per nftId (verified 2026-12-24). Mapping is
// immutable per token, cached forever in D1. Grid uses thumb, detail
// keeps full image. No thumb -> frontend falls back to full image.
let thumbTableReady = false;
async function enrichThumbs(env, rows) {
  const need = (rows || []).filter((r) => r && r.tokenId && !r.thumb);
  if (!need.length) return rows;
  try {
    if (!thumbTableReady) {
      await env.DB.prepare("CREATE TABLE IF NOT EXISTS nft_thumb (token_id TEXT PRIMARY KEY, thumb TEXT)").run();
      thumbTableReady = true;
    }
    const ids = need.map((r) => String(r.tokenId));
    const ph = ids.map(() => "?").join(",");
    const res = await env.DB.prepare(`SELECT token_id, thumb FROM nft_thumb WHERE token_id IN (${ph})`).bind(...ids).all();
    const hit = {};
    for (const row of (res && res.results) || []) hit[row.token_id] = row.thumb;
    const missing = [];
    for (const r of need) {
      if (hit[String(r.tokenId)]) r.thumb = hit[String(r.tokenId)];
      else if (r.nftId) missing.push(r);
    }
    if (missing.length) {
      // Emergency stability: one OKX host, 2.5s abort per fetch, max 8 in
      // flight, one batched D1 write. A slow OKX must never stall gallery.
      const writes = [];
      let idx = 0;
      const worker = async () => {
        while (idx < missing.length) {
          const r = missing[idx++];
          let d = null;
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), 2500);
          try {
            const resp = await fetch("https://web3.okx.com/priapi/v1/nft/market/asset/" + encodeURIComponent(r.nftId), {
              headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36", "Referer": "https://web3.okx.com/", "Accept": "application/json" },
              signal: ctrl.signal,
            });
            if (resp.ok) d = await resp.json();
          } catch {} finally { clearTimeout(timer); }
          const img = d && d.image && String(d.image).startsWith("https://static.okx.com/") ? String(d.image) : null;
          if (img) {
            r.thumb = img + "/type=list";
            writes.push(env.DB.prepare("INSERT OR REPLACE INTO nft_thumb (token_id, thumb) VALUES (?, ?)").bind(String(r.tokenId), r.thumb));
          }
        }
      };
      await Promise.all(Array.from({ length: Math.min(8, missing.length) }, worker));
      if (writes.length) {
        try {
          if (env.DB.batch) await env.DB.batch(writes);
          else for (const w of writes) await w.run();
        } catch {}
      }
    }
  } catch {}
  return rows;
}
async function rpcCall(url, to, data) {
  try {
    const r = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to, data }, "latest"] }),
    });
    const j = await r.json();
    return j && j.result && j.result !== "0x" ? j.result : null;
  } catch { return null; }
}
const padAddr = (a) => "0".repeat(24) + a.slice(2).toLowerCase();
async function nftFallbackCounts(wallet) {
  const [tct1, tape, behe] = await Promise.all([
    rpcCall("https://rpc.xlayer.tech", TCT1_CONTRACT, "0x70a08231" + padAddr(wallet)),
    rpcCall("https://bsc-dataseed.binance.org", "0xb1024b89886B9a34Aa4ff5F31C411D708b20a14C", "0x70a08231" + padAddr(wallet)),
    rpcCall("https://bsc-dataseed.binance.org", "0x1F5Cb4aeaE1807Bf60c3b9C0D8aDBCC14e91f12C", "0x70a08231" + padAddr(wallet)),
  ]);
  const num = (h) => (h ? Number(BigInt(h)) : 0);
  return { tct1: num(tct1), tape: num(tape), behe: num(behe) };
}
async function getNfts(request, env) {
  const wallet = (new URL(request.url).searchParams.get("wallet") || "").trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(wallet)) return fail(request, env, 400, "Wallet must be a valid 0x address.");
  let data = null;
  for (const url of [
    "https://bidnft.top/api/portfolio?wallet=" + encodeURIComponent(wallet),
    "https://bidnft.top/api/tips/owned?wallet=" + encodeURIComponent(wallet),
    "https://bidnft.top/api/portfolio?wallet=" + encodeURIComponent(wallet),
  ]) {
    data = await fetchJson(url, 20000);
    if (data && Array.isArray(data.rows) && data.rows.length) break;
    if (data && Array.isArray(data.rows) && data.count === 0) break;
  }
  if (data && Array.isArray(data.rows)) {
    const rows = data.rows.map(nftRow);
    await enrichThumbs(env, rows);
    const counts = await nftFallbackCounts(wallet).catch(() => ({ tct1: rows.length, tape: 0, behe: 0 }));
    return json(request, env, 200, {
      ok: true, wallet, count: rows.length, rows,
      floor: data.floor != null ? String(data.floor) : null, currency: data.currency || "OKB",
      circuit: { tape: counts.tape, behe: counts.behe },
    });
  }
  const counts = await nftFallbackCounts(wallet);
  return json(request, env, 200, {
    ok: true, wallet, count: counts.tct1, rows: [], floor: null, currency: "OKB",
    circuit: { tape: counts.tape, behe: counts.behe },
  });
}
async function getNftMeta(request, env) {
  const tokenId = (new URL(request.url).searchParams.get("tokenId") || "").trim();
  if (!/^\d{1,7}$/.test(tokenId)) return fail(request, env, 400, "Write an NFT ID number, like 8281.");
  const [meta, ownerHex] = await Promise.all([
    fetchJson("https://bidnft.top/api/tips/nft-meta?tokenId=" + encodeURIComponent(tokenId)),
    rpcCall("https://rpc.xlayer.tech", TCT1_CONTRACT, "0x6352211e" + BigInt(tokenId).toString(16).padStart(64, "0")),
  ]);
  const owner = ownerHex && ownerHex.length >= 66 ? "0x" + ownerHex.slice(-40) : null;
  if (!meta && !owner) return fail(request, env, 404, "NFT not found.");
  const nft = meta ? nftRow({ ...meta, tokenId }) : { tokenId, name: "TapeCode-Test1 #" + tokenId, image: null, rarity: "", chain: "X Layer", collection: "TapeCode-Test1" };
  // nft-meta upstream has no listing info; merge the live listed gallery
  // (same source as the home marketplace) so detail shows the real ask.
  let floor = null;
  try {
    const gal = await getGalleryData(env);
    if (gal && Array.isArray(gal.rows) && gal.rows.length) {
      floor = gal.rows[0].askPrice != null ? String(gal.rows[0].askPrice) : null;
      const hit = gal.rows.find((r) => String(r.tokenId) === String(tokenId));
      if (hit) {
        nft.listed = true;
        nft.askPrice = hit.askPrice != null ? String(hit.askPrice) : null;
        nft.currency = hit.currency || "OKB";
        nft.nftId = hit.nftId || nft.nftId || null;
        if (hit.bestOffer != null) nft.bestOffer = String(hit.bestOffer);
        if (!nft.image && hit.image) nft.image = hit.image;
        if (!nft.rarity && hit.rarity) nft.rarity = hit.rarity;
      }
    }
  } catch {}
  return json(request, env, 200, {
    ok: true,
    nft,
    floor,
    owner: owner && !/^0x0+$/.test(owner) ? owner : null,
  });
}



let galleryCache = { ts: 0, rows: null, count: 0 };
const RARITY_RANK = { Mythic: 0, Legendary: 1, Epic: 2, Rare: 3, Common: 4, "": 5 };
// gallery_cache ids: 2 = gallery stats, 3 = activity, 4 = holders,
// 5 = miner board, 6 = listed NFT gallery. Gallery used to share id 5
// with the miner board, so each overwrote the other and /api/nft-gallery
// served miner rows (no image/askPrice) -> home showed "could not load".
const GALLERY_CACHE_ID = 6;
function validGallery(d) {
  if (!d || !Array.isArray(d.rows)) return null;
  const rows = d.rows.filter((r) => r && r.tokenId != null && String(r.tokenId) !== "" && r.image && Number(r.askPrice) > 0); // hidden item hidden from public lists; direct search only
  if (!rows.length) return null;
  return { ts: d.ts || 0, rows, count: d.count || rows.length, bestOffer: d.bestOffer || null };
}
let galleryRefreshing=null;
async function refreshGalleryData(env, stale){
  if(galleryRefreshing) return galleryRefreshing;
  galleryRefreshing=(async()=>{
    let data=null;
    for(let attempt=0;attempt<3&&!data;attempt++){
      if(attempt) await new Promise((r)=>setTimeout(r,attempt*800));
      const d=await fetchJson("https://bidnft.top/api/gallery?mode=listed",attempt?15000:25000);
      if(d&&Array.isArray(d.rows)&&d.rows.length) data=d;
    }
    if(!data) return stale||null;
    const rows=data.rows.map((r)=>({...nftRow(r),owner:r.owner||null}))
      .filter((r)=>r.tokenId!=null&&String(r.tokenId)!==""&&r.image&&Number(r.askPrice)>0)
      .sort((a,b)=>Number(a.askPrice||999)-Number(b.askPrice||999));
    if(!rows.length) return stale||null;
    galleryCache={ts:Date.now(),rows:rows,count:data.count||rows.length,bestOffer:data.collectionOffer&&data.collectionOffer.price!=null?String(data.collectionOffer.price):null};
    try{await env.DB.prepare("INSERT INTO gallery_cache (id, ts, data) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET ts = excluded.ts, data = excluded.data").bind(GALLERY_CACHE_ID,galleryCache.ts,JSON.stringify(galleryCache)).run();}catch{}
    return galleryCache;
  })().finally(()=>{galleryRefreshing=null;});
  return galleryRefreshing;
}
async function getGalleryData(env, ctx){
  const mem=validGallery(galleryCache);
  if(mem&&Date.now()-mem.ts<15000) return mem;
  let stale=mem;
  try{
    const row=await env.DB.prepare("SELECT ts, data FROM gallery_cache WHERE id = ?").bind(GALLERY_CACHE_ID).first();
    if(row&&row.data){
      const d=validGallery(JSON.parse(row.data));
      if(d){galleryCache=d;if(Date.now()-row.ts<15000) return d;stale=d;}
    }
  }catch{}
  // Stale-while-revalidate: serve last good rows instantly (seconds-old),
  // refresh upstream in background. Never block page load 5-7s on upstream.
  if(stale){
    const p=refreshGalleryData(env,stale).catch(()=>null);
    if(ctx&&ctx.waitUntil) ctx.waitUntil(p);
    return stale;
  }
  return refreshGalleryData(env,null);
}
// ---------- Unlisted NFTs (Discover) ----------
// Scans the collection in a fixed pseudo-random order (stride permutation,
// covers every id), skips ids present in the live listed gallery and the
// hidden hidden item, then fills image/rarity from metadata and owner from chain
// (ownerOf via Multicall3). No invented rows: meta or owner missing -> skip.
// Dead/burned tokens are excluded: owner zero/burn address, missing rarity,
// or the generic TapeOut-logo placeholder image (same hash for every dead
// token, verified 2026-12-24). Only real art + rarity + real owner rows.
const DEAD_IMG_HASH = "1af30142215856215f9fef522b2e6f08f5d8e96a9cddd7bc14a012f3b35f37b7";
const VALID_RARITIES = new Set(["Mythic", "Legendary", "Epic", "Rare", "Common"]);
function isDeadOwner(owner) {
  if (!owner) return true;
  const o = String(owner).toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(o)) return true;
  if (/^0x0+$/.test(o)) return true; // zero address
  if (/^0x0{20,}dead$/.test(o)) return true; // 0x000...dead burn address
  if (/^0x0{20,}(beef|cafe|babe|f00d|burn)/.test(o)) return true; // vanity burn patterns
  return false;
}
function isRealNftRow(r) {
  return !!(r && VALID_RARITIES.has(r.rarity) && r.image &&
    !String(r.image).includes(DEAD_IMG_HASH) && !isDeadOwner(r.owner));
}
let unlistedMem = {};
async function getNftUnlisted(request, env) {
  const u = new URL(request.url);
  const limit = Math.min(48, Math.max(1, parseInt(u.searchParams.get("limit") || "24", 10) || 24));
  const offset = Math.max(0, parseInt(u.searchParams.get("offset") || "0", 10) || 0);
  const rarity = (u.searchParams.get("rarity") || "").trim();
  const key = "v3|" + offset + "|" + rarity.toLowerCase() + "|" + limit; // v2: dead-NFT filter, ignore pre-filter cache
  const mem = unlistedMem[key];
  if (mem && Date.now() - mem.ts < 60000 && mem.data.rows.every(isRealNftRow)) return json(request, env, 200, mem.data);
  try {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS unlisted_cache (k TEXT PRIMARY KEY, ts INTEGER, data TEXT)").run();
    const row = await env.DB.prepare("SELECT ts, data FROM unlisted_cache WHERE k = ?").bind(key).first();
    if (row && row.data && Date.now() - row.ts < 60000) {
      const d = JSON.parse(row.data);
      if (d && d.ok && Array.isArray(d.rows) && d.rows.every(isRealNftRow)) { unlistedMem[key] = { ts: row.ts, data: d }; return json(request, env, 200, d); }
    }
  } catch {}
  const [gal, supplyHex] = await Promise.all([
    getGalleryData(env).catch(() => null),
    rpcCall("https://rpc.xlayer.tech", TCT1_CONTRACT, "0x18160ddd"),
  ]);
  const supply = supplyHex ? Number(BigInt(supplyHex)) : 10000;
  const listed = new Set(((gal && gal.rows) || []).map((r) => String(r.tokenId)));
  const rows = [];
  let scanned = 0, filtered = 0;
  // Backfill budget: dead tokens are ~40% of scan hits, so scan well past
  // the page limit to still fill it with valid rows.
  const maxScan = rarity ? 960 : 240;
  while (rows.length < limit && scanned < maxScan && offset + scanned < supply) {
    const chunkIds = [];
    while (chunkIds.length < 48 && scanned + chunkIds.length < maxScan && offset + scanned + chunkIds.length < supply) {
      const k = offset + scanned + chunkIds.length;
      const id = String(((k * 7919) % supply) + 1);
      if (id !== "" && !listed.has(id)) chunkIds.push(id);
      else chunkIds.push(null);
    }
    scanned += chunkIds.length;
    const ids = chunkIds.filter(Boolean);
    if (!ids.length) continue;
    const metas = await Promise.all(ids.map((id) =>
      fetchJson("https://bidnft.top/api/tips/nft-meta?tokenId=" + encodeURIComponent(id), 10000).catch(() => null)));
    const cand = [];
    ids.forEach((id, i) => {
      const m = metas[i];
      if (!m || !m.image) { filtered++; return; }
      const row = nftRow({ ...m, tokenId: id });
      // Dead token pre-filter: no rarity or placeholder logo image.
      if (!VALID_RARITIES.has(row.rarity) || String(row.image).includes(DEAD_IMG_HASH)) { filtered++; return; }
      if (rarity && String(row.rarity || "").toLowerCase() !== rarity.toLowerCase()) return;
      row.listed = false; row.askPrice = null;
      cand.push(row);
    });
    if (cand.length) {
      let owners = [];
      try {
        const res = await multicall3("https://rpc.xlayer.tech",
          cand.map((r) => [TCT1_CONTRACT, "6352211e" + w64(r.tokenId)]));
        owners = (res || []).map((r) => (r && r.ok && r.data && r.data.length >= 64)
          ? "0x" + r.data.substr(24, 40).toLowerCase() : null);
      } catch {}
      cand.forEach((r, i) => { r.owner = owners[i] || null; });
    }
    for (const r of cand) {
      if (!isRealNftRow(r)) { filtered++; continue; } // dead/burn owner or missing owner
      if (rows.length < limit) rows.push(r);
    }
  }
  if (!rows.length && !gal) return fail(request, env, 502, "Unlisted NFTs could not load — try again.");
  const data = {
    ok: true, rows, offset, nextOffset: offset + scanned, scanned, filtered,
    supply, listedCount: gal ? (gal.count || listed.size) : null,
    rarity: rarity || null, updatedAt: Date.now(),
  };
  await enrichThumbs(env, rows);
  unlistedMem[key] = { ts: Date.now(), data };
  try {
    await env.DB.prepare("INSERT INTO unlisted_cache (k, ts, data) VALUES (?, ?, ?) ON CONFLICT(k) DO UPDATE SET ts = excluded.ts, data = excluded.data")
      .bind(key, Date.now(), JSON.stringify(data)).run();
  } catch {}
  return json(request, env, 200, data);
}
async function getNftGallery(request, env, ctx) {
  const u = new URL(request.url);
  const limit = Math.min(100, Math.max(1, parseInt(u.searchParams.get("limit") || "60", 10) || 60));
  const offset = Math.max(0, parseInt(u.searchParams.get("offset") || "0", 10) || 0);
  const data = await getGalleryData(env, ctx);
  if (!data) return fail(request, env, 502, "NFT gallery could not load — try again.");
  const rarity = (u.searchParams.get("rarity") || "").trim();
  const pool = (rarity ? data.rows.filter((r) => String(r.rarity || "").toLowerCase() === rarity.toLowerCase()) : data.rows.slice()).sort((a,b)=>Number(a.askPrice||999)-Number(b.askPrice||999));
  const rows = pool.slice(offset, offset + limit).map((r) => ({ ...r }));
  await enrichThumbs(env, rows);
  return json(request, env, 200, { ok: true, count: rarity ? pool.length : data.count, total: data.count, rarity: rarity || null, offset, rows });
}


// ---------- Live NFT activity (sales + mint/transfer) ----------
let activityCache = { ts: 0, data: null };
async function rpcJson(method, params) {
  try {
    const r = await fetch("https://rpc.xlayer.tech", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const j = await r.json();
    return j && j.result !== undefined ? j.result : null;
  } catch { return null; }
}
const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const topicAddr = (t) => (t && t.length >= 42 ? "0x" + t.slice(-40).toLowerCase() : null);
async function activityTables(env) {
  try {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS gallery_cache (id INTEGER PRIMARY KEY, ts INTEGER, data TEXT)").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS activity_from (tx TEXT PRIMARY KEY, frm TEXT)").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS activity_img (token_id TEXT PRIMARY KEY, image TEXT, rarity TEXT)").run();
  } catch {}
}
async function fillFromAddresses(env, rows) {
  // Fill seller (from) for newest sales from tx receipts, cached in D1.
  let budget = 12;
  for (const row of rows) {
    if (!row.tx || row.from) continue;
    try {
      const hit = await env.DB.prepare("SELECT frm FROM activity_from WHERE tx = ?").bind(row.tx).first();
      if (hit && hit.frm) { row.from = hit.frm; continue; }
    } catch {}
    if (budget-- <= 0) continue;
    const receipt = await rpcJson("eth_getTransactionReceipt", [row.tx]);
    const log = receipt && Array.isArray(receipt.logs) ? receipt.logs.find((l) =>
      String(l.address).toLowerCase() === TCT1_CONTRACT.toLowerCase() &&
      l.topics && l.topics[0] === TRANSFER_TOPIC && String(BigInt(l.topics[3] || "0x0")) === String(row.tokenId)) : null;
    if (log) {
      row.from = topicAddr(log.topics[1]);
      if (!row.to) row.to = topicAddr(log.topics[2]);
      try { await env.DB.prepare("INSERT OR REPLACE INTO activity_from (tx, frm) VALUES (?, ?)").bind(row.tx, row.from).run(); } catch {}
    }
  }
}
async function scanTransfers(env, saleTxs) {
  // Recent Mint/Transfer events from chain logs (100-block RPC limit -> chunked).
  const out = [];
  const bnHex = await rpcJson("eth_blockNumber", []);
  if (!bnHex) return out;
  const bn = Number(BigInt(bnHex));
  const chunks = [];
  for (let end = bn; end > bn - 600 && end > 0; end -= 100) chunks.push([Math.max(0, end - 99), end]);
  const results = await Promise.all(chunks.map(([a, b]) =>
    rpcJson("eth_getLogs", [{ address: TCT1_CONTRACT, topics: [TRANSFER_TOPIC], fromBlock: "0x" + a.toString(16), toBlock: "0x" + b.toString(16) }])));
  const logs = results.flatMap((r) => (Array.isArray(r) ? r : []))
    .sort((x, y) => Number(BigInt(y.blockNumber)) - Number(BigInt(x.blockNumber)));
  for (const log of logs.slice(0, 30)) {
    if (saleTxs.has(String(log.transactionHash).toLowerCase())) continue;
    const from = topicAddr(log.topics[1]), to = topicAddr(log.topics[2]);
    const tokenId = String(BigInt(log.topics[3] || "0x0"));
    if (tokenId === "") continue; // hidden from public activity
    // image required for every row
    let image = null, rarity = "";
    try {
      const hit = await env.DB.prepare("SELECT image, rarity FROM activity_img WHERE token_id = ?").bind(tokenId).first();
      if (hit) { image = hit.image; rarity = hit.rarity || ""; }
    } catch {}
    if (!image && out.length < 8) {
      const meta = await fetchJson("https://bidnft.top/api/tips/nft-meta?tokenId=" + encodeURIComponent(tokenId), 10000);
      if (meta && meta.image) {
        image = meta.image; rarity = rarityEn(meta.avatar || "");
        try { await env.DB.prepare("INSERT OR REPLACE INTO activity_img (token_id, image, rarity) VALUES (?, ?, ?)").bind(tokenId, image, rarity).run(); } catch {}
      }
    }
    if (!image) continue;
    const blk = await rpcJson("eth_getBlockByNumber", [log.blockNumber, false]);
    const ts = blk && blk.timestamp ? Number(BigInt(blk.timestamp)) : Math.floor(Date.now() / 1000);
    out.push({
      type: /^0x0+$/.test(from || "") ? "Mint" : "Transfer",
      tokenId, name: "TapeCode-Test1 #" + tokenId, image, rarity,
      price: null, currency: "OKB", priceUsd: null,
      from, to, time: ts, tx: log.transactionHash,
      txUrl: "https://www.oklink.com/xlayer/tx/" + log.transactionHash,
    });
    if (out.length >= 10) break;
  }
  return out;
}
async function galleryStatsCached(env) {
  try {
    const row = await env.DB.prepare("SELECT data FROM gallery_cache WHERE id = 6").first();
    if (row && row.data) { const d = JSON.parse(row.data); return { count: d.count || null, bestOffer: d.bestOffer || null }; }
  } catch {}
  return null;
}
let activityRefreshing=null;
// Activity rows: sale image is a static.okx.com thumb with no fallback.
// Set thumb=image, and where the meta cache (activity_img) already holds
// the taperelay full art for that token, use it as image so the frontend
// has a real second host to fall back to. Transfer rows already carry
// taperelay image; give them the cached OKX thumb when known. D1 hits
// only (batched IN queries) — no upstream fetch on this path.
async function enrichActivityImages(env, rows) {
  const list = (rows || []).filter((r) => r && r.tokenId && r.image);
  if (!list.length) return rows;
  for (const r of list) {
    if (!r.thumb && String(r.image).startsWith("https://static.okx.com/")) r.thumb = r.image;
  }
  const needFull = list.filter((r) => String(r.image).startsWith("https://static.okx.com/"));
  const needThumb = list.filter((r) => !r.thumb);
  if (!needFull.length && !needThumb.length) return rows;
  try {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS nft_thumb (token_id TEXT PRIMARY KEY, thumb TEXT)").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS activity_img (token_id TEXT PRIMARY KEY, image TEXT, rarity TEXT)").run();
    if (needFull.length) {
      const ids = [...new Set(needFull.map((r) => String(r.tokenId)))];
      const ph = ids.map(() => "?").join(",");
      const res = await env.DB.prepare(`SELECT token_id, image FROM activity_img WHERE token_id IN (${ph})`).bind(...ids).all();
      const hit = {};
      for (const row of (res && res.results) || []) hit[row.token_id] = row.image;
      for (const r of needFull) {
        const full = hit[String(r.tokenId)];
        if (full && !String(full).startsWith("https://static.okx.com/")) r.image = full;
      }
    }
    if (needThumb.length) {
      const ids = [...new Set(needThumb.map((r) => String(r.tokenId)))];
      const ph = ids.map(() => "?").join(",");
      const res = await env.DB.prepare(`SELECT token_id, thumb FROM nft_thumb WHERE token_id IN (${ph})`).bind(...ids).all();
      const hit = {};
      for (const row of (res && res.results) || []) hit[row.token_id] = row.thumb;
      for (const r of needThumb) if (hit[String(r.tokenId)]) r.thumb = hit[String(r.tokenId)];
    }
  } catch {}
  return rows;
}
async function getNftActivity(request, env, ctx) {
  if (activityCache.data && Date.now() - activityCache.ts < 8000)
    return json(request, env, 200, activityCache.data);
  await activityTables(env);
  let staleActivity = null;
  try {
    const row = await env.DB.prepare("SELECT ts, data FROM gallery_cache WHERE id = 3").first();
    if (row) {
      const d = JSON.parse(row.data);
      if (d && d.ok && Array.isArray(d.rows) && d.rows.length) { d.rows = d.rows.filter((r) => String(r.tokenId) !== ""); staleActivity = d; }
      if (staleActivity && Date.now() - row.ts < 10000) {
        await enrichActivityImages(env, staleActivity.rows);
        activityCache = { ts: row.ts, data: staleActivity };
        return json(request, env, 200, staleActivity);
      }
    }
  } catch {}
  if (staleActivity) {
    // Serve last good activity instantly; refresh in background.
    if (!activityRefreshing) {
      activityRefreshing = refreshNftActivity(env, staleActivity).catch(() => null).finally(() => { activityRefreshing = null; });
      if (ctx && ctx.waitUntil) ctx.waitUntil(activityRefreshing);
    }
    await enrichActivityImages(env, staleActivity.rows);
    return json(request, env, 200, staleActivity);
  }
  return json(request, env, 200, await refreshNftActivity(env, null));
}
async function refreshNftActivity(env, staleActivity) {
  const [trades, floorHist, okb, supplyHex, gallery] = await Promise.all([
    fetchJson("https://bidnft.top/api/trades", 20000),
    fetchJson("https://bidnft.top/api/floor-history", 15000),
    fetchJson("https://api.gateio.ws/api/v4/spot/tickers?currency_pair=OKB_USDT", 10000),
    rpcCall("https://rpc.xlayer.tech", TCT1_CONTRACT, "0x18160ddd"),
    galleryStatsCached(env),
  ]);
  const okbUsd = Array.isArray(okb) && okb[0] && okb[0].last ? Number(okb[0].last) : null;
  const sales = (trades && Array.isArray(trades.rows) ? trades.rows : []).map((r) => ({
    type: "Sale",
    tokenId: String(r.tokenId),
    nftId: r.nftId != null ? String(r.nftId) : null,
    owner: r.owner || null,
    name: "TapeCode-Test1 #" + r.tokenId,
    image: r.image || null,
    rarity: rarityEn(r.avatar || ""),
    price: r.price != null ? String(r.price) : null,
    currency: "OKB",
    priceUsd: r.price != null && okbUsd ? Math.round(Number(r.price) * okbUsd * 100) / 100 : null,
    from: r.from || null,
    to: r.to || null,
    time: Number(r.createOn) || null,
    tx: r.txId || null,
    txUrl: r.txId ? "https://www.oklink.com/xlayer/tx/" + r.txId : null,
  })).filter((r) => r.image && String(r.tokenId) !== "");
  await fillFromAddresses(env, sales).catch(() => {});
  // Seed thumb cache from sale thumbs so Discover/Unlisted can reuse them.
  try {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS nft_thumb (token_id TEXT PRIMARY KEY, thumb TEXT)").run();
    const seed = sales.filter((r) => r.image && String(r.image).startsWith("https://static.okx.com/"))
      .map((r) => env.DB.prepare("INSERT OR REPLACE INTO nft_thumb (token_id, thumb) VALUES (?, ?)").bind(String(r.tokenId), String(r.image)));
    if (seed.length) {
      if (env.DB.batch) await env.DB.batch(seed);
      else for (const w of seed) await w.run();
    }
  } catch {}
  const saleTxs = new Set(sales.map((r) => String(r.tx || "").toLowerCase()));
  const transfers = await scanTransfers(env, saleTxs).catch(() => []);
  const rows = [...sales, ...transfers].sort((a, b) => (b.time || 0) - (a.time || 0)).slice(0, 40);
  const items = supplyHex ? Number(BigInt(supplyHex)) : null;
  const listed = gallery ? gallery.count : null;
  const points = floorHist && Array.isArray(floorHist.points) ? floorHist.points : [];
  const vol30 = points.length ? Math.round(points.reduce((s, p) => s + (p.avg || 0) * (p.count || 0), 0)) : null;
  const data = {
    ok: true, updatedAt: Date.now(), rows,
    stats: {
      items,
      floor: floorHist && floorHist.floor != null ? String(floorHist.floor) : null,
      bestOffer: null, // filled below from gallery cache rows if present
      listed,
      listedPct: items && listed ? Math.round((listed / items) * 10000) / 100 : null,
      volume30d: vol30, floorPoints: points.slice(-30).map((p)=>({day:p.day,min:p.min,avg:p.avg,count:p.count})),
      currency: "OKB", okbUsd,
    },
  };
  if (gallery && gallery.bestOffer) data.stats.bestOffer = gallery.bestOffer;
  if (!rows.length && staleActivity) {
    // Upstream hiccup: serve last good rows instead of empty, keep retrying.
    activityCache = { ts: Date.now() - 15000, data: staleActivity };
    return staleActivity;
  }
  await enrichActivityImages(env, rows);
  activityCache = { ts: Date.now(), data };
  if (rows.length) {
    try {
      await env.DB.prepare("INSERT INTO gallery_cache (id, ts, data) VALUES (3, ?, ?) ON CONFLICT(id) DO UPDATE SET ts = excluded.ts, data = excluded.data")
        .bind(activityCache.ts, JSON.stringify(data)).run();
    } catch {}
  }
  return data; // caller wraps with json(); returning a Response here double-wrapped the cold path
}


// ---------- Top holders + miner leaderboard ----------
var KECCAK_RC=[0x0000000000000001n,0x0000000000008082n,0x800000000000808an,0x8000000080008000n,0x000000000000808bn,0x0000000080000001n,0x8000000080008081n,0x8000000000008009n,0x000000000000008an,0x0000000000000088n,0x0000000080008009n,0x000000008000000an,0x000000008000808bn,0x800000000000008bn,0x8000000000008089n,0x8000000000008003n,0x8000000000008002n,0x8000000000000080n,0x000000000000800an,0x800000008000000an,0x8000000080008081n,0x8000000000008080n,0x0000000080000001n,0x8000000080008008n];
var KECCAK_R=[[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]];
function keccak256(bytes){
  var M=(1n<<64n)-1n, rate=136, a=new Array(25).fill(0n);
  function rol(x,n){return n?((x<<BigInt(n))|(x>>BigInt(64-n)))&M:x;}
  var padded=Array.from(bytes); padded.push(1);
  while(padded.length%rate!==rate-1)padded.push(0);
  padded.push(128);
  for(var off=0;off<padded.length;off+=rate){
    for(var i=0;i<rate/8;i++){
      var lane=0n;
      for(var j=7;j>=0;j--)lane=(lane<<8n)|BigInt(padded[off+i*8+j]);
      a[i]^=lane;
    }
    for(var round=0;round<24;round++){
      var c=[],d=[],b=new Array(25);
      for(var x=0;x<5;x++)c[x]=a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20];
      for(var x2=0;x2<5;x2++)d[x2]=c[(x2+4)%5]^rol(c[(x2+1)%5],1);
      for(var x3=0;x3<5;x3++)for(var y=0;y<5;y++)a[x3+5*y]^=d[x3];
      for(var x4=0;x4<5;x4++)for(var y2=0;y2<5;y2++)b[y2+5*((2*x4+3*y2)%5)]=rol(a[x4+5*y2],KECCAK_R[x4][y2]);
      for(var x5=0;x5<5;x5++)for(var y3=0;y3<5;y3++)a[x5+5*y3]=(b[x5+5*y3]^((~b[(x5+1)%5+5*y3])&b[(x5+2)%5+5*y3]))&M;
      a[0]^=KECCAK_RC[round];
    }
  }
  var out=[];
  for(var i2=0;i2<4;i2++)for(var j2=0;j2<8;j2++)out.push(Number((a[i2]>>BigInt(j2*8))&255n));
  return out.slice(0,32);
}
function hexBytes(h){var b=[];for(var i=0;i<h.length;i+=2)b.push(parseInt(h.substr(i,2),16));return b;}
function bytesHex(b){return b.map(function(x){return x.toString(16).padStart(2,"0");}).join("");}
function minerKeyHex(procAddr,cid){
  var packed=hexBytes(procAddr.slice(2).toLowerCase()).concat(hexBytes(cid.toString(16).padStart(64,"0")));
  return bytesHex(keccak256(packed));
}
const MC3 = "0xcA11bde05977b3631167028862bE2a173976CA11";
const BEM_CONTRACT = "0x5ce033B2bFCa3Af30b3e8C8457DeaF776A8b695a";
const MINING_CONTRACT = "0x7E2E0DC66a3bD9103E69b766afA62d9f7b697b46";
const PROC_ADDR = { BEH: "0x1F5Cb4aeaE1807Bf60c3b9C0D8aDBCC14e91f12C", TAP: "0xb1024b89886B9a34Aa4ff5F31C411D708b20a14C" };
const w64 = (n) => BigInt(n).toString(16).padStart(64, "0");
const a64 = (a) => a.slice(2).toLowerCase().padStart(64, "0");
async function multicall3(rpcUrl, calls) {
  const tuples = calls.map(([to, data]) => {
    const pad = Math.ceil(data.length / 64) * 64;
    return a64(to) + w64(1) + w64(96) + w64(data.length / 2) + data.padEnd(pad, "0");
  });
  const offs = []; let pos = calls.length * 32;
  for (const t of tuples) { offs.push(w64(pos)); pos += t.length / 2; }
  const payload = "0x82ad56cb" + w64(32) + w64(calls.length) + offs.join("") + tuples.join("");
  const r = await rpcCall(rpcUrl, MC3, payload);
  if (!r) return null;
  const hexs = r.slice(2);
  const base = parseInt(hexs.substr(0, 64), 16) * 2;
  const n = parseInt(hexs.substr(base, 64), 16);
  const out = [];
  for (let i = 0; i < n; i++) {
    const off = parseInt(hexs.substr(base + 64 + i * 64, 64), 16) * 2;
    const p = base + 64 + off;
    const ok = parseInt(hexs.substr(p, 64), 16) === 1;
    const boff = parseInt(hexs.substr(p + 64, 64), 16) * 2;
    const blen = parseInt(hexs.substr(p + boff, 64), 16);
    out.push({ ok, data: hexs.substr(p + boff + 64, blen * 2) });
  }
  return out;
}
async function cacheGet(env, id) {
  try {
    await activityTables(env);
    const row = await env.DB.prepare("SELECT ts, data FROM gallery_cache WHERE id = ?").bind(id).first();
    if (row) return { ts: row.ts, data: JSON.parse(row.data) };
  } catch {}
  return null;
}
async function cachePut(env, id, data) {
  try {
    await env.DB.prepare("INSERT INTO gallery_cache (id, ts, data) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET ts = excluded.ts, data = excluded.data")
      .bind(id, Date.now(), JSON.stringify(data)).run();
  } catch {}
}
let holdersRefreshing = null;
async function getHolders(request, env, ctx) {
  const cached = await cacheGet(env, 4);
  if (cached && cached.data && cached.data.ok) {
    if (Date.now() - cached.ts < 60000) return json(request, env, 200, cached.data);
    // Stale-serve: the full ownerOf scan (10k NFTs) must never block a
    // click. Serve last good holders now, refresh once in background.
    if (!holdersRefreshing) {
      holdersRefreshing = refreshHolders(env, cached).catch(() => null).finally(() => { holdersRefreshing = null; });
      if (ctx && ctx.waitUntil) ctx.waitUntil(holdersRefreshing);
    }
    return json(request, env, 200, cached.data);
  }
  const data = await refreshHolders(env, cached);
  if (!data) return fail(request, env, 502, "Top holders could not load — try again.");
  return json(request, env, 200, data);
}
async function refreshHolders(env, cached) {
  let bem = null, nft = null;
  const [bemRes, supplyHex] = await Promise.all([
    fetchJson("https://api.binplorer.com/getTopTokenHolders/" + BEM_CONTRACT + "?apiKey=freekey&limit=20", 15000),
    rpcCall("https://rpc.xlayer.tech", TCT1_CONTRACT, "0x18160ddd"),
  ]);
  if (bemRes && Array.isArray(bemRes.holders) && bemRes.holders.length) {
    bem = bemRes.holders.map((h) => ({
      address: h.address,
      balance: Number(BigInt(h.rawBalance || h.balance || 0)) / 1e8,
      share: h.share != null ? Number(h.share) : null,
    }));
  }
  const supply = supplyHex ? Number(BigInt(supplyHex)) : 10000;
  try {
    const batches = [];
    for (let start = 1; start <= supply; start += 1000) {
      const calls = [];
      for (let id = start; id < Math.min(start + 1000, supply + 1); id++)
        calls.push([TCT1_CONTRACT, "6352211e" + w64(id)]);
      batches.push(multicall3("https://rpc.xlayer.tech", calls));
    }
    const results = await Promise.all(batches);
    const counts = {};
    let counted = 0;
    for (const res of results) {
      if (!res) continue;
      for (const r of res) {
        if (!r.ok || r.data.length < 64) continue;
        const owner = "0x" + r.data.substr(24, 40).toLowerCase();
        if (/^0x0+$/.test(owner)) continue;
        counts[owner] = (counts[owner] || 0) + 1;
        counted++;
      }
    }
    if (counted > supply * 0.9) {
      nft = Object.entries(counts).map(([address, count]) => ({ address, count }))
        .sort((a, b) => b.count - a.count).slice(0, 20);
      nft.totalOwners = Object.keys(counts).length;
    }
  } catch {}
  if (!bem && !nft) {
    if (cached && cached.data) return cached.data;
    return null;
  }
  const data = {
    ok: true, updatedAt: Date.now(),
    bem: bem || (cached && cached.data.bem) || null,
    nft: nft || (cached && cached.data.nft) || null,
    nftTotalOwners: nft ? nft.totalOwners : (cached && cached.data.nftTotalOwners) || null,
    nftSupply: supply,
    sources: { bem: "Binplorer holder index", nft: "X Layer ownerOf, all " + supply + " NFTs" },
  };
  if (data.nft) delete data.nft.totalOwners;
  await cachePut(env, 4, data);
  return data;
}
async function getBoard(request, env) {
  let cached = await cacheGet(env, 5);
  // Shape guard: id 5 once held NFT gallery rows too; never serve those as the board.
  if (cached && !(cached.data && cached.data.stats && Array.isArray(cached.data.rows) && cached.data.rows[0] && cached.data.rows[0].proc)) cached = null;
  if (cached && Date.now() - cached.ts < 60000) return json(request, env, 200, cached.data);
  const BSC = "https://bsc-dataseed.binance.org";
  try {
    const statCalls = [
      [MC3, "42cbb15c"], [MINING_CONTRACT, "6d1da431"], [MINING_CONTRACT, "cb29bf7d"],
      [MINING_CONTRACT, "ef6aff46"], [MINING_CONTRACT, "f9f8bdb7"], [MINING_CONTRACT, "b6cb58a5"],
      [MINING_CONTRACT, "d8d56ffb"], [BEM_CONTRACT, "18160ddd"],
    ];
    const sres = await multicall3(BSC, statCalls);
    if (!sres) throw new Error("stats rpc");
    const sv = sres.map((r) => (r.ok && r.data ? BigInt("0x" + r.data) : 0n));
    const tasks = Number(sv[5]) || 267;
    const verifWeight = Number(sv[3]);
    const rate = Number(sv[4]) / 1e8;
    const dailyEmission = rate * 86400;
    const unverBps = Number(sv[6]);
    const calls = [];
    for (let t = 1; t <= tasks; t++) {
      calls.push([MINING_CONTRACT, "11d5a55c" + w64(t) + a64(PROC_ADDR.BEH)]);
      calls.push([MINING_CONTRACT, "11d5a55c" + w64(t) + a64(PROC_ADDR.TAP)]);
    }
    const chunks = [];
    for (let i = 0; i < calls.length; i += 180) chunks.push(multicall3(BSC, calls.slice(i, i + 180)));
    const res = (await Promise.all(chunks)).flatMap((x) => x || []);
    const leaders = [];
    res.forEach((r, i) => {
      if (!r || !r.ok || r.data.length < 128) return;
      const holder = Number(BigInt("0x" + r.data.substr(0, 64)));
      if (holder > 0) leaders.push({ task: Math.floor(i / 2) + 1, proc: i % 2 === 0 ? "BEH" : "TAP", cid: holder - 1 });
    });
    const gcalls = leaders.map((l) => [MINING_CONTRACT, "0527edc2" + minerKeyHex(PROC_ADDR[l.proc], l.cid)]);
    const gchunks = [];
    for (let i = 0; i < gcalls.length; i += 180) gchunks.push(multicall3(BSC, gcalls.slice(i, i + 180)));
    const gres = (await Promise.all(gchunks)).flatMap((x) => x || []);
    const miners = [];
    gres.forEach((r, i) => {
      if (!r || !r.ok || r.data.length < 64 * 22) return;
      const f = (k) => r.data.substr(k * 64, 64);
      const num = (k) => Number(BigInt("0x" + f(k)));
      const l = leaders[i];
      const vw = num(19);
      miners.push({
        proc: l.proc, procName: l.proc === "BEH" ? "Behemoth" : "TapeOut", cid: l.cid,
        task: num(2) || l.task, mult: num(7) || (l.proc === "BEH" ? 6 : 1),
        registrant: "0x" + f(10).substr(24, 40), nand: num(11), latch: num(12),
        bonus: num(14), weight: vw,
        estPerDay: verifWeight ? Math.round((vw / verifWeight) * dailyEmission * (1 - unverBps / 10000) * 100) / 100 : null,
      });
    });
    miners.sort((a, b) => b.weight - a.weight);
    if (!miners.length) throw new Error("no miners");
    const data = {
      ok: true, updatedAt: Date.now(), block: Number(sv[0]),
      stats: {
        miners: Number(sv[1]), verified: Number(sv[2]), verifWeight,
        dailyEmission: Math.round(dailyEmission), tasks,
        filledSlots: leaders.length, supply: Number(sv[7]) / 1e8,
      },
      rows: miners.slice(0, 30),
      source: "BNB Chain mining contract, live",
    };
    await cachePut(env, 5, data);
    return json(request, env, 200, data);
  } catch (e) {
    if (cached) return json(request, env, 200, cached.data);
    return fail(request, env, 502, "Miner leaderboard could not load — try again.");
  }
}

async function searchNfts(request, env) {
  const q = (new URL(request.url).searchParams.get("q") || "").trim().toLowerCase();
  if (!q) return fail(request, env, 400, "Write an NFT ID or name.");
  const data = await getGalleryData(env, ctx);
  if (!data) return fail(request, env, 502, "NFT search could not load — try again.");
  const digits = q.replace(/[^0-9]/g, "");
  let rows = data.rows.filter((r) => {
    const name = String(r.name || "").toLowerCase();
    if (String(r.tokenId) === "") return false; // exact-ID search reaches it via meta fallback below
    return (digits && String(r.tokenId) === digits) || name.includes(q) || String(r.tokenId).includes(q);
  }).slice(0, 60);
  if (!rows.length && /^\d{1,7}$/.test(digits)) {
    const meta = await fetchJson("https://bidnft.top/api/tips/nft-meta?tokenId=" + encodeURIComponent(digits));
    if (meta) rows = [{ ...nftRow({ ...meta, tokenId: digits }), owner: meta.owner || null }];
  }
  return json(request, env, 200, { ok: true, q, count: rows.length, rows });
}


// ===== Red packets: tracking only. Funds live in the creator's own
// on-chain escrow contract; this API stores metadata + claim records
// and verifies the packet exists on BNB Chain before accepting it. =====
const RP_TOKENS = {
  BNB: "0x0000000000000000000000000000000000000000",
  OKB: "0x0000000000000000000000000000000000000000",
  BEM: "0x5ce033b2bfca3af30b3e8c8457deaf776a8b695a",
  USDT: "0x55d398326f99059ff775485246999027b3197955",
};
const RP_DEC = { BNB: 18, OKB: 18, BEM: 8, USDT: 18 };
const RP_CHAIN_OF = { BNB: 56, BEM: 56, USDT: 56, OKB: 196 };
const RP_RPCS = {
  56: ["https://bsc-dataseed.binance.org/", "https://bsc-rpc.publicnode.com"],
  196: ["https://rpc.xlayer.tech", "https://xlayerrpc.okx.com"],
};
const rpChain = (v, token) => {
  const c = Number(v);
  if (c === 56 || c === 196) return c;
  return RP_CHAIN_OF[token] || 56;
};
const rpKey = (chain, contract, packetId) =>
  chain === 196
    ? "196:" + contract.toLowerCase() + ":" + packetId
    : contract.toLowerCase() + ":" + packetId;
async function rpEthCall(chain, to, data) {
  for (const rpc of RP_RPCS[chain] || RP_RPCS[56]) {
    try {
      const r = await fetch(rpc, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to, data }, "latest"] }),
      });
      const j = await r.json();
      if (j.result && j.result !== "0x") return j.result;
    } catch {}
  }
  return null;
}
const isAddr = (a) => /^0x[0-9a-fA-F]{40}$/.test(String(a || ""));

async function ensurePacketTables(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS red_packets (id TEXT PRIMARY KEY, contract TEXT NOT NULL, packet_id INTEGER NOT NULL, creator TEXT NOT NULL, token TEXT NOT NULL, total TEXT NOT NULL, count INTEGER NOT NULL, msg TEXT, tx_hash TEXT, expiry INTEGER, verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)"
  ).run();
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS gift_history (id TEXT PRIMARY KEY, creator TEXT NOT NULL, kind TEXT NOT NULL, link TEXT NOT NULL, title TEXT, amount TEXT, token TEXT, count INTEGER, expiry INTEGER, receiver TEXT, msg TEXT, created_at INTEGER NOT NULL)"
  ).run();
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS red_claims (id TEXT PRIMARY KEY, packet_key TEXT NOT NULL, claimer TEXT NOT NULL, tx_hash TEXT, created_at INTEGER NOT NULL, UNIQUE(packet_key, claimer))"
  ).run();
}

function rpUnits(amount, dec) {
  const parts = String(amount).trim().split(".");
  if (parts.length > 2 || !/^\d+$/.test(parts[0] || "") || !/^\d*$/.test(parts[1] || "")) return null;
  const frac = parts[1] || "";
  if (frac.length > dec) return null;
  return BigInt(parts[0]) * 10n ** BigInt(dec) + BigInt((frac + "0".repeat(dec)).slice(0, dec) || "0");
}

async function rpVerifyOnChain(contract, packetId, creator, token, total, count, chain) {
  try {
    chain = rpChain(chain, token);
    if (RP_CHAIN_OF[token] !== chain) return false;
    const data = "0xd0a9e0c0" + BigInt(packetId).toString(16).padStart(64, "0");
    const result = await rpEthCall(chain, contract, data);
    if (!result) return false;
    const h = result.slice(2);
    const word = (i) => h.slice(i * 64, i * 64 + 64);
    const onCreator = "0x" + word(0).slice(24);
    const onToken = "0x" + word(1).slice(24);
    const onTotal = BigInt("0x" + word(2));
    const onCount = Number(BigInt("0x" + word(4)));
    return (
      onCreator.toLowerCase() === creator.toLowerCase() &&
      onToken.toLowerCase() === RP_TOKENS[token] &&
      onTotal === rpUnits(total, RP_DEC[token]) &&
      onCount === count
    );
  } catch {
    return false;
  }
}

async function createPacketRecord(request, env) {
  const body = await readBody(request);
  if (!body) return fail(request, env, 400, "Invalid JSON body.");
  const contract = String(body.contract || "");
  const creator = String(body.creator || "");
  const token = String(body.token || "").toUpperCase();
  const total = String(body.total || "").trim();
  const packetId = Number(body.packetId);
  const count = Number(body.count);
  if (!isAddr(contract) || !isAddr(creator)) return fail(request, env, 400, "Invalid address.");
  if (!RP_TOKENS[token]) return fail(request, env, 400, "Token must be BEM, USDT, BNB or OKB.");
  const chain = rpChain(body.chain, token);
  if (RP_CHAIN_OF[token] !== chain) return fail(request, env, 400, "Token/chain mismatch.");
  if (!Number.isInteger(packetId) || packetId < 0) return fail(request, env, 400, "Invalid packet id.");
  if (!Number.isInteger(count) || count < 1 || count > 1000) return fail(request, env, 400, "Invalid count.");
  if (!rpUnits(total, RP_DEC[token]) || rpUnits(total, RP_DEC[token]) <= 0n)
    return fail(request, env, 400, "Invalid total.");
  await ensurePacketTables(env);
  const verified = (await rpVerifyOnChain(contract, packetId, creator, token, total, count, chain)) ? 1 : 0;
  const key = rpKey(chain, contract, packetId);
  await env.DB.prepare(
    "INSERT INTO red_packets (id, contract, packet_id, creator, token, total, count, msg, tx_hash, expiry, verified, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) " +
    "ON CONFLICT(id) DO UPDATE SET verified = MAX(verified, excluded.verified), " +
    "msg = CASE WHEN excluded.msg != '' THEN excluded.msg ELSE msg END, " +
    "tx_hash = CASE WHEN excluded.tx_hash != '' THEN excluded.tx_hash ELSE tx_hash END, " +
    "expiry = COALESCE(excluded.expiry, expiry)"
  )
    .bind(key, contract.toLowerCase(), packetId, creator.toLowerCase(), token, total, count,
      String(body.msg || "").slice(0, 120), String(body.txHash || "").slice(0, 80),
      Number(body.expiry) || null, verified, Date.now())
    .run();
  return json(request, env, 201, { ok: true, id: key, chain, verified: !!verified });
}

async function getPacketRecord(request, env) {
  const url = new URL(request.url);
  const contract = String(url.searchParams.get("contract") || "");
  const packetId = Number(url.searchParams.get("id"));
  if (!isAddr(contract) || !Number.isInteger(packetId)) return fail(request, env, 400, "Invalid packet.");
  const chain = rpChain(url.searchParams.get("chain"));
  await ensurePacketTables(env);
  const key = rpKey(chain, contract, packetId);
  const packet = await env.DB.prepare("SELECT * FROM red_packets WHERE id = ?").bind(key).first();
  if (packet) packet.chain = chain;
  const claims = await env.DB.prepare(
    "SELECT claimer, tx_hash, created_at FROM red_claims WHERE packet_key = ? ORDER BY created_at ASC"
  ).bind(key).all();
  return json(request, env, 200, { ok: true, packet: packet || null, claims: claims.results || [] });
}

async function recordPacketClaim(request, env) {
  const body = await readBody(request);
  if (!body) return fail(request, env, 400, "Invalid JSON body.");
  const contract = String(body.contract || "");
  const claimer = String(body.claimer || "");
  const packetId = Number(body.packetId);
  if (!isAddr(contract) || !isAddr(claimer) || !Number.isInteger(packetId))
    return fail(request, env, 400, "Invalid claim.");
  const chain = rpChain(body.chain);
  await ensurePacketTables(env);
  const key = rpKey(chain, contract, packetId);
  // Never trust the client: a claim is recorded only if the contract
  // itself says this wallet claimed. Stops fake claim counts.
  let onChain = false;
  try {
    const data = "0x873f6f9e" + BigInt(packetId).toString(16).padStart(64, "0") +
      claimer.toLowerCase().replace("0x", "").padStart(64, "0");
    const result = await rpEthCall(chain, contract, data);
    onChain = !!(result && BigInt(result) !== 0n);
  } catch { onChain = false; }
  if (!onChain) return fail(request, env, 400, "Claim not found on-chain.");
  await env.DB.prepare(
    "INSERT OR IGNORE INTO red_claims (id, packet_key, claimer, tx_hash, created_at) VALUES (?, ?, ?, ?, ?)"
  )
    .bind(crypto.randomUUID(), key, claimer.toLowerCase(), String(body.txHash || "").slice(0, 80), Date.now())
    .run();
  return json(request, env, 201, { ok: true });
}

// ===== Gasless red-packet claim relayer =====
// The relayer wallet ONLY pays gas. It calls claimTo(id, recipient,
// code) on the V3 escrow: the contract sends the share only to the
// recipient named in the tx, one claim per recipient, creator cannot
// claim, and the secret hash-chain code from the share link is
// required. The relayer cannot touch escrow funds, other packets, or
// the creator refund. Its key lives in the RELAYER_PRIVATE_KEY Worker
// secret (never in code) and the wallet should hold only small gas
// amounts. RELAYER_ENABLED="0" is the kill switch.
const RP_V3 = "0x8f0c1521a66afaef7a519a4acb63f9ab12b6e690";
const RP_GASLESS_CAP = { // max share per gasless claim, in token units
  BNB: 50000000000000000n,      // 0.05 BNB
  OKB: 1000000000000000000n,    // 1 OKB
  USDT: 25000000000000000000n,  // 25 USDT
  BEM: 600000000n,              // 6 BEM (8 decimals)
};
// keccak256: reuses the implementation above (top-holders section).
const hexToBytes = (h) => {
  h = h.replace(/^0x/, "");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
};
const bytesToHex = (b) => Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
// secp256k1 (BigInt) — signing only, for the relayer gas wallet.
const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
                0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
const modP = (a) => ((a % SECP_P) + SECP_P) % SECP_P;
const modN = (a) => ((a % SECP_N) + SECP_N) % SECP_N;
function modInv(a, m) {
  let [oldR, r] = [((a % m) + m) % m, m], [oldS, s] = [1n, 0n];
  while (r) { const q = oldR / r; [oldR, r] = [r, oldR - q * r]; [oldS, s] = [s, oldS - q * s]; }
  return ((oldS % m) + m) % m;
}
function pointAdd(p, q) {
  if (!p) return q; if (!q) return p;
  let lam;
  if (p[0] === q[0]) {
    if (modP(p[1] + q[1]) === 0n) return null;
    lam = modP(3n * p[0] * p[0] * modInv(2n * p[1], SECP_P));
  } else lam = modP((q[1] - p[1]) * modInv(q[0] - p[0], SECP_P));
  const x = modP(lam * lam - p[0] - q[0]);
  return [x, modP(lam * (p[0] - x) - p[1])];
}
function pointMul(k, p = SECP_G) {
  let r = null, a = p;
  while (k > 0n) { if (k & 1n) r = pointAdd(r, a); a = pointAdd(a, a); k >>= 1n; }
  return r;
}
function relayerAddress(privHex) {
  const pub = pointMul(BigInt("0x" + privHex.replace(/^0x/, "")));
  const raw = new Uint8Array(64);
  raw.set(hexToBytes(pub[0].toString(16).padStart(64, "0")), 0);
  raw.set(hexToBytes(pub[1].toString(16).padStart(64, "0")), 32);
  return "0x" + bytesToHex(keccak256(raw)).slice(24);
}
async function hmacSha256(key, data) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}
async function ecdsaSign(privHex, hashBytes) {
  const d = BigInt("0x" + privHex.replace(/^0x/, ""));
  const z = modN(BigInt("0x" + bytesToHex(hashBytes)));
  // RFC 6979 deterministic k (HMAC-SHA256)
  const bx = hexToBytes(d.toString(16).padStart(64, "0"));
  const bh = hexToBytes(z.toString(16).padStart(64, "0"));
  let v = new Uint8Array(32).fill(1), k = new Uint8Array(32).fill(0);
  const cat = (...arrs) => { const o = new Uint8Array(arrs.reduce((a, x) => a + x.length, 0)); let i = 0; for (const a of arrs) { o.set(a, i); i += a.length; } return o; };
  k = await hmacSha256(k, cat(v, new Uint8Array([0]), bx, bh));
  v = await hmacSha256(k, v);
  k = await hmacSha256(k, cat(v, new Uint8Array([1]), bx, bh));
  v = await hmacSha256(k, v);
  for (;;) {
    v = await hmacSha256(k, v);
    const cand = BigInt("0x" + bytesToHex(v));
    if (cand >= 1n && cand < SECP_N) {
      const R = pointMul(cand);
      const r = modN(R[0]);
      if (r !== 0n) {
        let s = modN(modInv(cand, SECP_N) * (z + r * d));
        if (s !== 0n) {
          let rec = Number(R[1] & 1n) | (R[0] >= SECP_N ? 2 : 0);
          if (s > SECP_N / 2n) { s = SECP_N - s; rec ^= 1; }
          return { r, s, rec };
        }
      }
    }
    k = await hmacSha256(k, cat(v, new Uint8Array([0])));
    v = await hmacSha256(k, v);
  }
}
function rlpEncode(item) {
  if (Array.isArray(item)) {
    const payload = item.map(rlpEncode);
    const len = payload.reduce((a, x) => a + x.length, 0);
    const head = len < 56 ? [0xc0 + len] : [0xf7 + len.toString(16).length / 2, ...hexToBytes(len.toString(16).padStart(len.toString(16).length % 2 ? len.toString(16).length + 1 : len.toString(16).length, "0"))];
    const out = new Uint8Array(head.length + len);
    out.set(head, 0);
    let i = head.length;
    for (const p of payload) { out.set(p, i); i += p.length; }
    return out;
  }
  const bytes = item instanceof Uint8Array ? item : hexToBytes(item);
  if (bytes.length === 1 && bytes[0] < 0x80) return bytes;
  if (bytes.length < 56) return new Uint8Array([0x80 + bytes.length, ...bytes]);
  const lenHex = bytes.length.toString(16);
  const lenBytes = hexToBytes(lenHex.length % 2 ? "0" + lenHex : lenHex);
  return new Uint8Array([0xb7 + lenBytes.length, ...lenBytes, ...bytes]);
}
const intBytes = (v) => v === 0n ? new Uint8Array(0) : hexToBytes(v.toString(16).length % 2 ? "0" + v.toString(16) : v.toString(16));
async function signLegacyTx(privHex, tx) {
  const fields = [intBytes(tx.nonce), intBytes(tx.gasPrice), intBytes(tx.gas),
    hexToBytes(tx.to), intBytes(tx.value || 0n), hexToBytes(tx.data)];
  const sighash = keccak256(rlpEncode([...fields, intBytes(BigInt(tx.chainId)), new Uint8Array(0), new Uint8Array(0)]));
  const { r, s, rec } = await ecdsaSign(privHex, sighash);
  const v = BigInt(tx.chainId) * 2n + 35n + BigInt(rec);
  return "0x" + bytesToHex(rlpEncode([...fields, intBytes(v), intBytes(r), intBytes(s)]));
}
async function rpRpcCall(chain, method, params) {
  let lastErr = null;
  for (const rpc of RP_RPCS[chain] || RP_RPCS[56]) {
    try {
      const r = await fetch(rpc, { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
      const j = await r.json();
      if (j.error) throw new Error(j.error.message || "RPC error");
      if (j.result !== undefined) return j.result;
    } catch (e) { lastErr = e; }
  }
  throw lastErr || new Error("RPC unavailable");
}
async function gaslessClaim(request, env) {
  const body = await readBody(request);
  if (!body) return fail(request, env, 400, "Invalid JSON body.");
  if (env.RELAYER_ENABLED === "0" || !env.RELAYER_PRIVATE_KEY)
    return fail(request, env, 503, "Free claim is not switched on yet — use connect wallet & Claim for now.");
  const chain = rpChain(body.chain);
  const contract = String(body.contract || "").toLowerCase();
  const packetId = Number(body.packetId);
  const recipient = String(body.recipient || "").toLowerCase();
  const reveal = String(body.reveal || "").toLowerCase().replace(/^0x/, "");
  if (contract !== RP_V3) return fail(request, env, 400, "Free claim is only for new red packets.");
  if (!Number.isInteger(packetId) || packetId < 0) return fail(request, env, 400, "Invalid packet id.");
  if (!isAddr(recipient)) return fail(request, env, 400, "Paste a valid wallet address.");
  if (!/^[0-9a-f]{64}$/.test(reveal)) return fail(request, env, 400, "Invalid claim code.");
  await ensurePacketTables(env);
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS gasless_log (id TEXT PRIMARY KEY, ip_hash TEXT, chain INTEGER, packet_key TEXT, recipient TEXT, tx_hash TEXT, created_at INTEGER NOT NULL)").run();
  // rate limits: 5/hour per IP, 200/day global
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const ipHash = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(ip))));
  const now = Date.now();
  const hourCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM gasless_log WHERE ip_hash = ? AND created_at > ?").bind(ipHash, now - 3600000).first();
  if (hourCount && hourCount.c >= 5) return fail(request, env, 429, "Too many free claims from this connection — try again in an hour, or claim with your wallet.");
  const dayCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM gasless_log WHERE created_at > ?").bind(now - 86400000).first();
  if (dayCount && dayCount.c >= 200) return fail(request, env, 429, "Free claim limit reached for today — claim with your wallet instead.");
  // on-chain preflight (source of truth)
  const pad = (v) => BigInt(v).toString(16).padStart(64, "0");
  const infoHex = await rpEthCall(chain, contract, "0xd0a9e0c0" + pad(packetId));
  if (!infoHex) return fail(request, env, 404, "Packet not found on-chain.");
  const h = infoHex.slice(2), word = (i) => h.slice(i * 64, i * 64 + 64);
  const creator = "0x" + word(0).slice(24), tokenAddr = "0x" + word(1).slice(24);
  const share = BigInt("0x" + word(3)), count = Number(BigInt("0x" + word(4)));
  const claimed = Number(BigInt("0x" + word(5))), expiry = Number(BigInt("0x" + word(6)));
  const refunded = BigInt("0x" + word(7)) !== 0n, codeHash = word(8);
  const tokenName = Object.keys(RP_TOKENS).find((t) => RP_TOKENS[t] === tokenAddr && RP_CHAIN_OF[t] === chain);
  if (!tokenName) return fail(request, env, 400, "Unknown packet token.");
  if (recipient === creator) return fail(request, env, 400, "The creator cannot claim their own packet.");
  if (refunded) return fail(request, env, 400, "This packet was refunded.");
  if (Date.now() / 1000 > expiry) return fail(request, env, 400, "This packet has expired.");
  if (claimed >= count) return fail(request, env, 400, "All packets have been claimed.");
  if (share > RP_GASLESS_CAP[tokenName])
    return fail(request, env, 403, "This packet is too large for free claim — claim with your wallet instead.");
  const revealHash = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", hexToBytes(reveal))));
  if (revealHash !== codeHash)
    return json(request, env, 409, { ok: false, code: "code-race", error: "Claim code just changed — tap Claim again." });
  const alreadyHex = await rpEthCall(chain, contract, "0x873f6f9e" + pad(packetId) + recipient.slice(2).padStart(64, "0"));
  if (alreadyHex && BigInt(alreadyHex) !== 0n)
    return fail(request, env, 400, "This address already claimed this packet.");
  const priv = String(env.RELAYER_PRIVATE_KEY).replace(/^0x/, "");
  if (!/^[0-9a-fA-F]{64}$/.test(priv)) return fail(request, env, 503, "Free claim is not configured correctly.");
  const relayer = relayerAddress(priv);
  const data = "0x46ffe078" + pad(packetId) + recipient.slice(2).padStart(64, "0") + reveal;
  // simulate first: never burn gas on a reverting claim
  try { await rpRpcCall(chain, "eth_call", [{ from: relayer, to: contract, data }, "latest"]); }
  catch (e) { return fail(request, env, 400, "This claim would fail on-chain: " + String(e.message || e).slice(0, 140)); }
  let gas;
  try { gas = BigInt(await rpRpcCall(chain, "eth_estimateGas", [{ from: relayer, to: contract, data }])); }
  catch { gas = 150000n; }
  if (gas > 250000n) return fail(request, env, 400, "Claim gas is unusually high — claim with your wallet instead.");
  gas = gas * 13n / 10n;
  const gasPrice = BigInt(await rpRpcCall(chain, "eth_gasPrice", []));
  const balance = BigInt(await rpRpcCall(chain, "eth_getBalance", [relayer, "latest"]));
  if (balance < gas * gasPrice * 2n)
    return fail(request, env, 503, "Free claim is temporarily out of gas funds — claim with your wallet instead.");
  // reserve log row first (rate limit + duplicate guard)
  const logId = crypto.randomUUID();
  const packetKey = rpKey(chain, contract, packetId);
  const dup = await env.DB.prepare("SELECT id FROM gasless_log WHERE packet_key = ? AND recipient = ? AND tx_hash IS NOT NULL AND tx_hash != ''").bind(packetKey, recipient).first();
  if (dup) return fail(request, env, 400, "This address already claimed this packet.");
  await env.DB.prepare("INSERT INTO gasless_log (id, ip_hash, chain, packet_key, recipient, tx_hash, created_at) VALUES (?, ?, ?, ?, ?, '', ?)")
    .bind(logId, ipHash, chain, packetKey, recipient, now).run();
  try {
    const nonce = BigInt(await rpRpcCall(chain, "eth_getTransactionCount", [relayer, "pending"]));
    const raw = await signLegacyTx(priv, { chainId: chain, nonce, gasPrice, gas, to: contract, value: 0n, data });
    const txHash = await rpRpcCall(chain, "eth_sendRawTransaction", [raw]);
    await env.DB.prepare("UPDATE gasless_log SET tx_hash = ? WHERE id = ?").bind(txHash, logId).run();
    // wait for receipt so success is real, not assumed
    let receipt = null;
    for (let i = 0; i < 20 && !receipt; i++) {
      await new Promise((res) => setTimeout(res, 2000));
      try { receipt = await rpRpcCall(chain, "eth_getTransactionReceipt", [txHash]); } catch {}
    }
    if (receipt && receipt.status === "0x0")
      return fail(request, env, 400, "Claim transaction failed on-chain — tap Claim again.");
    try {
      await env.DB.prepare("INSERT OR IGNORE INTO red_claims (id, packet_key, claimer, tx_hash, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(crypto.randomUUID(), packetKey, recipient, txHash, Date.now()).run();
    } catch {}
    return json(request, env, 201, { ok: true, txHash, recipient, chain });
  } catch (e) {
    await env.DB.prepare("DELETE FROM gasless_log WHERE id = ? AND (tx_hash IS NULL OR tx_hash = '')").bind(logId).run().catch(() => {});
    return fail(request, env, 502, "Free claim could not be sent: " + String(e.message || e).slice(0, 140));
  }
}


// ===== V4 commit-reveal gasless claim (recipient-bound) =====
// Step 1 (commit): client sends ONLY the commitment hash. It reveals
// nothing about the secret code, but binds the share to one recipient.
// Step 2 (reveal): after >=2 blocks the client sends reveal+salt to
// this relayer, which submits immediately. A mempool bot copying the
// reveal tx can only pay the committed recipient. The V4 contract
// address is allowlisted via env.RP_V4_CONTRACT (set after Tonmoy
// deploys V4); until then both endpoints refuse. Reveal/salt are
// never stored or logged.
async function rpV4Preflight(request, env, body) {
  if (env.RELAYER_ENABLED === "0" || !env.RELAYER_PRIVATE_KEY)
    return { err: fail(request, env, 503, "Free claim is not switched on yet — claim with your wallet instead.") };
  const v4 = String(env.RP_V4_CONTRACT || "").toLowerCase();
  if (!isAddr(v4))
    return { err: fail(request, env, 503, "Free claim is paused for the security upgrade.") };
  const chain = 56;
  const contract = String(body.contract || "").toLowerCase();
  const packetId = Number(body.packetId);
  const recipient = String(body.recipient || "").toLowerCase();
  if (contract !== v4) return { err: fail(request, env, 400, "Free claim is only for new red packets.") };
  if (!Number.isInteger(packetId) || packetId < 0) return { err: fail(request, env, 400, "Invalid packet id.") };
  if (!isAddr(recipient)) return { err: fail(request, env, 400, "Paste a valid wallet address.") };
  const pad = (v) => BigInt(v).toString(16).padStart(64, "0");
  const infoHex = await rpEthCall(chain, contract, "0xd0a9e0c0" + pad(packetId));
  if (!infoHex) return { err: fail(request, env, 404, "Packet not found on-chain.") };
  const h = infoHex.slice(2), word = (i) => h.slice(i * 64, i * 64 + 64);
  const creator = "0x" + word(0).slice(24), tokenAddr = "0x" + word(1).slice(24);
  const share = BigInt("0x" + word(3)), count = Number(BigInt("0x" + word(4)));
  const claimed = Number(BigInt("0x" + word(5))), expiry = Number(BigInt("0x" + word(6)));
  const refunded = BigInt("0x" + word(7)) !== 0n, codeHash = word(8);
  const tokenName = Object.keys(RP_TOKENS).find((t) => RP_TOKENS[t] === tokenAddr && RP_CHAIN_OF[t] === chain);
  if (!tokenName) return { err: fail(request, env, 400, "Unknown packet token.") };
  if (recipient === creator) return { err: fail(request, env, 400, "The creator cannot claim their own packet.") };
  if (refunded) return { err: fail(request, env, 400, "This packet was refunded.") };
  if (Date.now() / 1000 > expiry) return { err: fail(request, env, 400, "This packet has expired.") };
  if (claimed >= count) return { err: fail(request, env, 400, "All packets have been claimed.") };
  if (share > RP_GASLESS_CAP[tokenName])
    return { err: fail(request, env, 403, "This packet is too large for free claim — claim with your wallet instead.") };
  const alreadyHex = await rpEthCall(chain, contract, "0x873f6f9e" + pad(packetId) + recipient.slice(2).padStart(64, "0"));
  if (alreadyHex && BigInt(alreadyHex) !== 0n)
    return { err: fail(request, env, 400, "This address already claimed this packet.") };
  const priv = String(env.RELAYER_PRIVATE_KEY).replace(/^0x/, "");
  if (!/^[0-9a-fA-F]{64}$/.test(priv)) return { err: fail(request, env, 503, "Free claim is not configured correctly.") };
  return { chain, contract, packetId, recipient, codeHash, priv, pad };
}
async function rpRelayerSend(request, env, ctx, data, kind) {
  const { chain, contract, packetId, recipient, priv } = ctx;
  const relayer = relayerAddress(priv);
  try { await rpRpcCall(chain, "eth_call", [{ from: relayer, to: contract, data }, "latest"]); }
  catch (e) { return { err: fail(request, env, 400, "This claim would fail on-chain — tap Claim again.") }; }
  let gas;
  try { gas = BigInt(await rpRpcCall(chain, "eth_estimateGas", [{ from: relayer, to: contract, data }])); }
  catch { gas = 150000n; }
  if (gas > 250000n) return { err: fail(request, env, 400, "Claim gas is unusually high — claim with your wallet instead.") };
  gas = gas * 13n / 10n;
  const gasPrice = BigInt(await rpRpcCall(chain, "eth_gasPrice", []));
  const balance = BigInt(await rpRpcCall(chain, "eth_getBalance", [relayer, "latest"]));
  if (balance < gas * gasPrice * 2n)
    return { err: fail(request, env, 503, "Free claim is temporarily out of gas funds — claim with your wallet instead.") };
  await ensurePacketTables(env);
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS gasless_log (id TEXT PRIMARY KEY, ip_hash TEXT, chain INTEGER, packet_key TEXT, recipient TEXT, tx_hash TEXT, created_at INTEGER NOT NULL)").run();
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const ipHash = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(ip))));
  const now = Date.now();
  const hourCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM gasless_log WHERE ip_hash = ? AND created_at > ?").bind(ipHash, now - 3600000).first();
  if (hourCount && hourCount.c >= 20) return { err: fail(request, env, 429, "Too many free claims from this connection — try again in an hour, or claim with your wallet.") };
  const dayCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM gasless_log WHERE created_at > ?").bind(now - 86400000).first();
  if (dayCount && dayCount.c >= 400) return { err: fail(request, env, 429, "Free claim limit reached for today — claim with your wallet instead.") };
  const logId = crypto.randomUUID();
  const packetKey = rpKey(chain, contract, packetId) + ":" + kind;
  await env.DB.prepare("INSERT INTO gasless_log (id, ip_hash, chain, packet_key, recipient, tx_hash, created_at) VALUES (?, ?, ?, ?, ?, '', ?)")
    .bind(logId, ipHash, chain, packetKey, recipient, now).run();
  try {
    const nonce = BigInt(await rpRpcCall(chain, "eth_getTransactionCount", [relayer, "pending"]));
    const raw = await signLegacyTx(priv, { chainId: chain, nonce, gasPrice, gas, to: contract, value: 0n, data });
    const txHash = await rpRpcCall(chain, "eth_sendRawTransaction", [raw]);
    await env.DB.prepare("UPDATE gasless_log SET tx_hash = ? WHERE id = ?").bind(txHash, logId).run();
    let receipt = null;
    for (let i = 0; i < 20 && !receipt; i++) {
      await new Promise((res) => setTimeout(res, 2000));
      try { receipt = await rpRpcCall(chain, "eth_getTransactionReceipt", [txHash]); } catch {}
    }
    if (receipt && receipt.status === "0x0")
      return { err: json(request, env, 409, { ok: false, code: "code-race", error: "Claim code just changed — tap Claim again." }) };
    return { txHash, receipt };
  } catch (e) {
    await env.DB.prepare("DELETE FROM gasless_log WHERE id = ? AND (tx_hash IS NULL OR tx_hash = '')").bind(logId).run().catch(() => {});
    return { err: fail(request, env, 502, "Free claim could not be sent — tap Claim again.") };
  }
}
async function gaslessCommit(request, env) {
  const body = await readBody(request);
  if (!body) return fail(request, env, 400, "Invalid JSON body.");
  const commitment = String(body.commitment || "").toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/.test(commitment)) return fail(request, env, 400, "Invalid commitment.");
  const ctx = await rpV4Preflight(request, env, body);
  if (ctx.err) return ctx.err;
  const existing = await rpEthCall(ctx.chain, ctx.contract, "0x839df945" + commitment);
  if (existing && BigInt(existing) !== 0n)
    return json(request, env, 200, { ok: true, commitBlock: Number(BigInt(existing)) });
  const data = "0xdfbe94a2" + ctx.pad(ctx.packetId) + commitment;
  const sent = await rpRelayerSend(request, env, ctx, data, "commit");
  if (sent.err) return sent.err;
  const commitBlock = sent.receipt ? parseInt(sent.receipt.blockNumber, 16)
    : Number(BigInt(await rpRpcCall(ctx.chain, "eth_blockNumber", [])));
  return json(request, env, 201, { ok: true, txHash: sent.txHash, commitBlock });
}
async function gaslessReveal(request, env) {
  const body = await readBody(request);
  if (!body) return fail(request, env, 400, "Invalid JSON body.");
  const reveal = String(body.reveal || "").toLowerCase().replace(/^0x/, "");
  const salt = String(body.salt || "").toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/.test(reveal) || !/^[0-9a-f]{64}$/.test(salt))
    return fail(request, env, 400, "Invalid claim code.");
  const ctx = await rpV4Preflight(request, env, body);
  if (ctx.err) return ctx.err;
  const revealHash = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", hexToBytes(reveal))));
  if (revealHash !== ctx.codeHash)
    return json(request, env, 409, { ok: false, code: "code-race", error: "Claim code just changed — tap Claim again." });
  // Verify the on-chain commitment really binds this recipient before
  // spending gas: packed contract|chainid|id|reveal|recipient|salt.
  const packed = new Uint8Array(20 + 32 + 32 + 32 + 20 + 32); let o = 0;
  const put = (b) => { packed.set(b, o); o += b.length; };
  put(hexToBytes(ctx.contract)); put(hexToBytes(ctx.pad(56))); put(hexToBytes(ctx.pad(ctx.packetId)));
  put(hexToBytes(reveal)); put(hexToBytes(ctx.recipient)); put(hexToBytes(salt));
  const commitment = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", packed)));
  const committedAtHex = await rpEthCall(ctx.chain, ctx.contract, "0x839df945" + commitment);
  const committedAt = committedAtHex ? Number(BigInt(committedAtHex)) : 0;
  if (!committedAt) return fail(request, env, 400, "No commitment found — tap Claim again.");
  const nowBlock = Number(BigInt(await rpRpcCall(ctx.chain, "eth_blockNumber", [])));
  if (nowBlock < committedAt + 2) return fail(request, env, 409, "Almost ready — tap Claim again in a few seconds.");
  if (nowBlock > committedAt + 100)
    return json(request, env, 409, { ok: false, code: "code-race", error: "Commitment expired — tap Claim again." });
  const data = "0x20ea5419" + ctx.pad(ctx.packetId) + ctx.recipient.slice(2).padStart(64, "0") + reveal + salt;
  const sent = await rpRelayerSend(request, env, ctx, data, "reveal");
  if (sent.err) return sent.err;
  try {
    await env.DB.prepare("INSERT OR IGNORE INTO red_claims (id, packet_key, claimer, tx_hash, created_at) VALUES (?, ?, ?, ?, ?)")
      .bind(crypto.randomUUID(), rpKey(ctx.chain, ctx.contract, ctx.packetId), ctx.recipient, sent.txHash, Date.now()).run();
  } catch {}
  return json(request, env, 201, { ok: true, txHash: sent.txHash, recipient: ctx.recipient, chain: ctx.chain });
}

// ===== Gasless NFT gift claim (X Layer escrow) =====
// Sender escrowed one TapeCode-Test1 NFT + a small OKB gas fund in
// TapeScanNftGift; only SHA-256(seed) is on-chain, the seed exists
// only in the share link. Claimer pastes an address; the relayer
// submits claimTo(id, recipient, seed) and is reimbursed from the
// sender-funded gas fund, so the claimer pays zero fee. Without the
// seed nobody can claim — bots watching the contract see only the
// hash. Seed is never stored/logged here.
const NFT_GIFT_ESCROW = "0x3fbf2b4005180344bc4785ab07980976213528f3";
const NFT_GIFT_COLLECTION = "0x0e91460d6823c711643e650a9a4c0cc21de41614";
async function nftGiftGaslessClaim(request, env) {
  const body = await readBody(request);
  if (!body) return fail(request, env, 400, "Invalid JSON body.");
  if (env.RELAYER_ENABLED === "0" || !env.RELAYER_PRIVATE_KEY)
    return fail(request, env, 503, "Free claim is not switched on yet — use connect wallet & Claim for now (the sender's gas fund pays you back).");
  const chain = 196;
  const contract = String(body.contract || "").toLowerCase();
  const giftId = Number(body.giftId);
  const recipient = String(body.recipient || "").toLowerCase();
  const reveal = String(body.reveal || "").toLowerCase().replace(/^0x/, "");
  if (contract !== NFT_GIFT_ESCROW) return fail(request, env, 400, "Unknown NFT gift contract.");
  if (!Number.isInteger(giftId) || giftId < 0) return fail(request, env, 400, "Invalid gift id.");
  if (!isAddr(recipient)) return fail(request, env, 400, "Paste a valid wallet address.");
  if (!/^[0-9a-f]{64}$/.test(reveal)) return fail(request, env, 400, "Invalid claim code — open the full share link.");
  await ensurePacketTables(env);
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS gasless_log (id TEXT PRIMARY KEY, ip_hash TEXT, chain INTEGER, packet_key TEXT, recipient TEXT, tx_hash TEXT, created_at INTEGER NOT NULL)").run();
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const ipHash = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(ip))));
  const now = Date.now();
  const hourCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM gasless_log WHERE ip_hash = ? AND created_at > ?").bind(ipHash, now - 3600000).first();
  if (hourCount && hourCount.c >= 5) return fail(request, env, 429, "Too many free claims from this connection — try again in an hour, or claim with your wallet.");
  const dayCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM gasless_log WHERE created_at > ?").bind(now - 86400000).first();
  if (dayCount && dayCount.c >= 200) return fail(request, env, 429, "Free claim limit reached for today — claim with your wallet instead.");
  const pad = (v) => BigInt(v).toString(16).padStart(64, "0");
  // gifts(id): creator, tokenId, gasFund, expiry, codeHash, claimed, refunded
  const infoHex = await rpEthCall(chain, contract, "0xd6065935" + pad(giftId));
  if (!infoHex) return fail(request, env, 404, "NFT gift not found on-chain.");
  const h = infoHex.slice(2), word = (i) => h.slice(i * 64, i * 64 + 64);
  if (h.length < 64 * 7) return fail(request, env, 404, "NFT gift not found on-chain.");
  const creator = "0x" + word(0).slice(24);
  const tokenId = BigInt("0x" + word(1));
  const gasFund = BigInt("0x" + word(2));
  const expiry = Number(BigInt("0x" + word(3)));
  const codeHash = word(4);
  const claimed = BigInt("0x" + word(5)) !== 0n;
  const refunded = BigInt("0x" + word(6)) !== 0n;
  if (creator === "0x0000000000000000000000000000000000000000")
    return fail(request, env, 404, "NFT gift not found on-chain.");
  if (recipient === creator) return fail(request, env, 400, "The sender cannot claim their own gift.");
  if (claimed) return fail(request, env, 400, "This NFT gift was already claimed.");
  if (refunded) return fail(request, env, 400, "This NFT gift was refunded to the sender.");
  if (Date.now() / 1000 > expiry) return fail(request, env, 400, "This NFT gift has expired.");
  const revealHash = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", hexToBytes(reveal))));
  if (revealHash !== codeHash)
    return fail(request, env, 403, "Secret claim code does not match — open the full share link from the sender.");
  const ownerHex = await rpEthCall(chain, NFT_GIFT_COLLECTION, "0x6352211e" + pad(tokenId));
  const owner = ownerHex ? "0x" + ownerHex.slice(-40).toLowerCase() : "";
  if (owner !== contract) return fail(request, env, 400, "NFT is not in the gift escrow anymore.");
  const priv = String(env.RELAYER_PRIVATE_KEY).replace(/^0x/, "");
  if (!/^[0-9a-fA-F]{64}$/.test(priv)) return fail(request, env, 503, "Free claim is not configured correctly.");
  const relayer = relayerAddress(priv);
  const data = "0x46ffe078" + pad(giftId) + recipient.slice(2).padStart(64, "0") + reveal;
  try { await rpRpcCall(chain, "eth_call", [{ from: relayer, to: contract, data }, "latest"]); }
  catch (e) { return fail(request, env, 400, "This claim would fail on-chain: " + String(e.message || e).slice(0, 140)); }
  let gas;
  try { gas = BigInt(await rpRpcCall(chain, "eth_estimateGas", [{ from: relayer, to: contract, data }])); }
  catch { gas = 150000n; }
  if (gas > 250000n) return fail(request, env, 400, "Claim gas is unusually high — claim with your wallet instead.");
  gas = gas * 13n / 10n;
  const gasPrice = BigInt(await rpRpcCall(chain, "eth_gasPrice", []));
  // Sender prepaid the claim fee: only relay when the gas fund covers
  // the network fee, so the relayer never subsidises and the claimer
  // truly pays zero. Otherwise honest wallet-claim fallback (the
  // claimer then receives the gas fund themselves).
  if (gasFund < gas * gasPrice)
    return fail(request, env, 503, "Free claim gas fund is too small right now — use connect wallet & Claim (the sender's gas fund pays you back).");
  const balance = BigInt(await rpRpcCall(chain, "eth_getBalance", [relayer, "latest"]));
  if (balance < gas * gasPrice * 2n)
    return fail(request, env, 503, "Free claim is temporarily out of gas funds — claim with your wallet instead.");
  const logId = crypto.randomUUID();
  const giftKey = "nftgift:" + giftId;
  const dup = await env.DB.prepare("SELECT id FROM gasless_log WHERE packet_key = ? AND tx_hash IS NOT NULL AND tx_hash != ''").bind(giftKey).first();
  if (dup) return fail(request, env, 400, "This NFT gift was already claimed.");
  await env.DB.prepare("INSERT INTO gasless_log (id, ip_hash, chain, packet_key, recipient, tx_hash, created_at) VALUES (?, ?, ?, ?, ?, '', ?)")
    .bind(logId, ipHash, chain, giftKey, recipient, now).run();
  try {
    const nonce = BigInt(await rpRpcCall(chain, "eth_getTransactionCount", [relayer, "pending"]));
    const raw = await signLegacyTx(priv, { chainId: chain, nonce, gasPrice, gas, to: contract, value: 0n, data });
    const txHash = await rpRpcCall(chain, "eth_sendRawTransaction", [raw]);
    await env.DB.prepare("UPDATE gasless_log SET tx_hash = ? WHERE id = ?").bind(txHash, logId).run();
    let receipt = null;
    for (let i = 0; i < 20 && !receipt; i++) {
      await new Promise((res) => setTimeout(res, 2000));
      try { receipt = await rpRpcCall(chain, "eth_getTransactionReceipt", [txHash]); } catch {}
    }
    if (receipt && receipt.status === "0x0")
      return fail(request, env, 400, "Claim transaction failed on-chain — tap Claim again.");
    return json(request, env, 201, { ok: true, txHash, recipient, tokenId: tokenId.toString(), chain });
  } catch (e) {
    await env.DB.prepare("DELETE FROM gasless_log WHERE id = ? AND (tx_hash IS NULL OR tx_hash = '')").bind(logId).run().catch(() => {});
    return fail(request, env, 502, "Free claim could not be sent: " + String(e.message || e).slice(0, 140));
  }
}

async function saveGiftHistory(request, env) {
  const body = await readBody(request);
  if (!body) return fail(request, env, 400, "Invalid JSON body.");
  const creator = String(body.creator || "");
  const kind = String(body.kind || "").toLowerCase();
  const link = String(body.link || "").slice(0, 2000);
  if (!isAddr(creator)) return fail(request, env, 400, "Invalid creator wallet.");
  if (!["nft", "token"].includes(kind)) return fail(request, env, 400, "Invalid gift kind.");
  if (!/^https:\/\/(www\.)?(tapescan\.online|tapescan\.pages\.dev|tapesob\.pages\.dev)\//.test(link) || !link.includes("#gift="))
    return fail(request, env, 400, "Invalid gift link.");
  await ensurePacketTables(env);
  await env.DB.prepare(
    "INSERT OR IGNORE INTO gift_history (id, creator, kind, link, title, amount, token, count, expiry, receiver, msg, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(link, creator.toLowerCase(), kind, link,
    String(body.title || "").slice(0, 120), String(body.amount || "").slice(0, 40),
    String(body.token || "").slice(0, 12), Number(body.count) || null,
    Number(body.expiry) || null, String(body.receiver || "").slice(0, 60),
    String(body.msg || "").slice(0, 120), Date.now()).run();
  return json(request, env, 201, { ok: true });
}

async function getGiftHistory(request, env) {
  const url = new URL(request.url);
  const creator = String(url.searchParams.get("creator") || "");
  if (!isAddr(creator)) return fail(request, env, 400, "Invalid creator wallet.");
  await ensurePacketTables(env);
  // A packet whose first verification hit an RPC hiccup must not vanish
  // from its creator's history: re-verify pending rows on read.
  const pending = await env.DB.prepare(
    "SELECT * FROM red_packets WHERE creator = ? AND verified = 0 ORDER BY created_at DESC LIMIT 10"
  ).bind(creator.toLowerCase()).all();
  for (const pk of pending.results || []) {
    if (await rpVerifyOnChain(pk.contract, pk.packet_id, pk.creator, pk.token, pk.total, pk.count, RP_CHAIN_OF[pk.token] || 56)) {
      await env.DB.prepare("UPDATE red_packets SET verified = 1 WHERE id = ?").bind(pk.id).run();
    }
  }
  // Only chain-verified packets ever appear in history: nobody can plant
  // a fake packet in another wallet's history.
  const packets = await env.DB.prepare(
    "SELECT p.*, (SELECT COUNT(*) FROM red_claims c WHERE c.packet_key = p.id) AS claims_count FROM red_packets p WHERE p.creator = ? AND p.verified = 1 ORDER BY p.created_at DESC LIMIT 50"
  ).bind(creator.toLowerCase()).all();
  const gifts = await env.DB.prepare(
    "SELECT * FROM gift_history WHERE creator = ? ORDER BY created_at DESC LIMIT 50"
  ).bind(creator.toLowerCase()).all();
  const packetRows = (packets.results || []).map((pk) => ({ ...pk, chain: RP_CHAIN_OF[pk.token] || 56 }));
  return json(request, env, 200, { ok: true, packets: packetRows, gifts: gifts.results || [] });
}


// ---------- NFT marketplace (OKX Seaport orders via listing data provider) ----------
async function upstreamPost(path, payload) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 30000);
  try {
    const r = await fetch("https://bidnft.top" + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": "Mozilla/5.0 TapeScan" },
      body: JSON.stringify(payload),
      signal: ctrl.signal,
    });
    const data = await r.json().catch(() => null);
    return { status: r.status, data };
  } catch { return { status: 502, data: null }; } finally { clearTimeout(t); }
}
function marketParams(body, needPrice) {
  const wallet = String((body && body.wallet) || "").trim();
  const tokenId = String((body && body.tokenId) || "").trim();
  const nftId = String((body && body.nftId) || "").trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(wallet)) return { error: "Connect a valid wallet first." };
  if (!/^\d{1,7}$/.test(tokenId)) return { error: "Invalid NFT ID." };
  const out = { wallet, tokenId };
  if (/^\d+$/.test(nftId)) out.nftId = nftId;
  if (needPrice) {
    const price = String((body && body.price) || "").trim();
    if (!/^\d+(\.\d+)?$/.test(price) || Number(price) <= 0) return { error: "Write a valid price in OKB." };
    out.price = price;
  }
  return { payload: out };
}
async function marketProxy(request, env, path, needPrice) {
  const body = await readBody(request);
  const p = marketParams(body, needPrice);
  if (p.error) return fail(request, env, 400, p.error);
  const up = await upstreamPost(path, p.payload);
  if (!up.data) return fail(request, env, 502, "Marketplace did not answer — try again.");
  if (up.data.error) return fail(request, env, up.status >= 400 ? up.status : 400, "Listing may have changed — refresh and try again.");
  return json(request, env, 200, { ok: true, ...up.data });
}
async function marketListConfirm(request, env) {
  const body = await readBody(request);
  const endpoint = String((body && body.endpoint) || "");
  const signature = String((body && body.signature) || "");
  if (endpoint !== "/priapi/v1/nft/trading/seaport/step/submitOrder" || !body || typeof body.body !== "object" || !/^0x[0-9a-fA-F]+$/.test(signature))
    return fail(request, env, 400, "Listing signature is incomplete — try again.");
  const up = await upstreamPost("/api/portfolio/list/confirm", { endpoint, body: body.body, signature });
  if (!up.data) return fail(request, env, 502, "Marketplace did not answer — try again.");
  if (up.data.error) return fail(request, env, up.status >= 400 ? up.status : 400, "Listing could not be submitted — refresh and try again.");
  return json(request, env, 200, { ok: true, ...up.data });
}
async function marketDelistConfirm(request, env) {
  const body = await readBody(request);
  const tokenId = String((body && body.tokenId) || "").trim();
  if (!/^\d{1,7}$/.test(tokenId)) return fail(request, env, 400, "Invalid NFT ID.");
  const up = await upstreamPost("/api/portfolio/delist/confirm", { tokenId });
  return json(request, env, 200, { ok: true, ...(up.data || {}) });
}

/* ---- Wallet token discovery (real tokens only, spam hidden) ----
   Source of truth for "real": PancakeSwap's curated extended token list
   (chainId 56). We balanceOf-scan that list for the wallet, so a new real
   token shows automatically, while random spam/scam airdrops (never on the
   curated list) cannot appear. Extra filters below hide impersonators and
   illiquid/no-price dust even if a list entry ever goes bad. */
const WT_KNOWN_ADDRS = new Set([
  "0x5ce033b2bfca3af30b3e8c8457deaF776a8b695a".toLowerCase(), // BEM
  "0x55d398326f99059ff775485246999027b3197955", // USDT
  "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d", // USDC
  "0xc5f0f7b66764f6ec8c8dff7ba683102295e16409", // FDUSD
  "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c", // WBNB
  "0x0e09fabb73bd3ade0a17ecc321fd13a19e81ce82", // CAKE
  "0x2170ed0880ac9a755fd29b2688956bd959f933f8", // ETH (BSC)
  "0x7130d2a12b9bcbfAe4f2634d864a1ee1ce3ead9c".toLowerCase(), // BTCB
  "0x1af3f329e8be154074d8769d1ffa4ee058b1dbc3", // DAI
]);
const WT_KNOWN_SYMS = new Set(["BNB","BEM","USDT","USDC","FDUSD","WBNB","CAKE","ETH","BTCB","BTC","DAI"]);
const WT_SPAM_RE = /(https?:|www\.|\.(com|io|xyz|net|org|site|top|fun|vip|live)\b|claim|airdrop|visit|free\s|reward|bonus|voucher|promo|giveaway|presale|mint\s?now)/i;
let wtListCache = null; // {at, tokens:[{addr,sym,name,dec,logo}]}
const wtAddrCache = new Map(); // addr -> {at, data}
async function wtTokenList() {
  if (wtListCache && Date.now() - wtListCache.at < 6 * 3600 * 1000) return wtListCache.tokens;
  const d = await fetchJson("https://tokens.pancakeswap.finance/pancakeswap-extended.json", 15000);
  if (!d || !Array.isArray(d.tokens)) return wtListCache ? wtListCache.tokens : null;
  const seen = new Set(); const out = [];
  for (const t of d.tokens) {
    if (!t || t.chainId !== 56 || !/^0x[0-9a-fA-F]{40}$/.test(t.address || "")) continue;
    const a = t.address.toLowerCase();
    if (seen.has(a) || WT_KNOWN_ADDRS.has(a)) continue;
    seen.add(a);
    out.push({ addr: t.address, sym: String(t.symbol || "").slice(0, 20), name: String(t.name || t.symbol || "").slice(0, 60), dec: Number(t.decimals == null ? 18 : t.decimals), logo: t.logoURI || null });
  }
  wtListCache = { at: Date.now(), tokens: out };
  return out;
}
/* One Multicall3 eth_call scans the whole list (public BSC nodes rate-limit
   JSON-RPC batches above ~20 eth_calls, verified 2026-12-24). */
async function wtMulticallBalances(list, address) {
  const word = (n) => BigInt(n).toString(16).padStart(64, "0");
  const balData = "70a08231" + "0".repeat(24) + address.slice(2).toLowerCase();
  const elems = list.map((t) =>
    "0".repeat(24) + t.addr.slice(2).toLowerCase() + word(1) + word(0x60) + word(36) + balData + "0".repeat(56));
  let pos = elems.length * 32; const offsets = [];
  for (const e of elems) { offsets.push(word(pos)); pos += e.length / 2; }
  const calldata = "0x82ad56cb" + word(0x20) + word(elems.length) + offsets.join("") + elems.join("");
  const urls = ["https://bsc-dataseed.binance.org", "https://bsc-dataseed1.bnbchain.org", "https://bsc-dataseed2.bnbchain.org"];
  for (const url of urls) {
    const res = await rpcCall(url, "0xcA11bde05977b3631167028862bE2a173976CA11", calldata);
    if (!res || res.length < 130) continue;
    try {
      const hex = res.slice(2);
      const wAt = (bytePos) => Number(BigInt("0x" + hex.substr(bytePos * 2, 64)));
      const len = wAt(32);
      if (len !== list.length) continue;
      const out = new Array(len).fill(0n);
      for (let i = 0; i < len; i++) {
        const p = 64 + wAt(64 + i * 32);
        const success = wAt(p);
        const boff = wAt(p + 32);
        const blen = wAt(p + boff);
        if (success && blen > 0 && blen <= 32)
          out[i] = BigInt("0x" + (hex.substr((p + boff + 32) * 2, blen * 2) || "0"));
      }
      return out;
    } catch { continue; }
  }
  return null;
}
function wtIsSpam(t) {
  const sym = (t.sym || "").trim(), name = (t.name || "").trim();
  if (!sym || sym.length > 14) return true;
  if (WT_KNOWN_SYMS.has(sym.toUpperCase())) return true; // impersonator: known symbol, wrong contract
  if (WT_SPAM_RE.test(sym) || WT_SPAM_RE.test(name)) return true;
  const emoji = (sym + name).match(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/gu);
  if (emoji && emoji.length >= 2) return true;
  return false;
}
async function getWalletTokens(request, env) {
  const address = (new URL(request.url).searchParams.get("address") || "").trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) return fail(request, env, 400, "Address must be a valid 0x address.");
  const key = address.toLowerCase();
  const hit = wtAddrCache.get(key);
  if (hit && Date.now() - hit.at < 60000) return json(request, env, 200, hit.data);
  const list = await wtTokenList();
  if (!list) return fail(request, env, 502, "Token list unavailable right now.");
  const bals = await wtMulticallBalances(list, address);
  if (!bals) return fail(request, env, 502, "BNB Chain node did not answer — try again.");
  const held = [];
  bals.forEach((raw, i) => { if (raw > 0n) held.push({ ...list[i], raw }); });
  let filtered = 0;
  const clean = held.filter((t) => { if (wtIsSpam(t)) { filtered++; return false; } return true; });
  // Live price + liquidity from DexScreener (best BSC pair per token).
  const priceOf = {};
  for (let i = 0; i < clean.length; i += 30) {
    const part = clean.slice(i, i + 30);
    let d = await fetchJson("https://api.dexscreener.com/latest/dex/tokens/" + part.map((t) => t.addr).join(","), 12000);
    if (!d) { await new Promise((r) => setTimeout(r, 800)); d = await fetchJson("https://api.dexscreener.com/latest/dex/tokens/" + part.map((t) => t.addr).join(","), 12000); }
    if (!d) return fail(request, env, 502, "Price feed did not answer — try again.");
    for (const p of (d && d.pairs) || []) {
      if (!p || p.chainId !== "bsc" || !p.baseToken || !p.priceUsd) continue;
      const a = String(p.baseToken.address || "").toLowerCase();
      const liq = (p.liquidity && p.liquidity.usd) || 0;
      if (!priceOf[a] || liq > priceOf[a].liq)
        priceOf[a] = { price: parseFloat(p.priceUsd), liq, img: (p.info && p.info.imageUrl) || null };
    }
  }
  const tokens = [];
  for (const t of clean) {
    const p = priceOf[t.addr.toLowerCase()];
    if (!p || !(p.price > 0) || p.liq < 1000) { filtered++; continue; } // no market / illiquid = hidden
    const base = 10n ** BigInt(t.dec);
    const bal = Number(t.raw / base) + Number(t.raw % base) / Number(base);
    const usd = bal * p.price;
    if (!(usd >= 0.01)) { filtered++; continue; } // dust
    tokens.push({ addr: t.addr, sym: t.sym, name: t.name, dec: t.dec, bal, priceUsd: p.price, usd, liq: Math.round(p.liq),
      logo: t.logo || p.img || ("https://raw.githubusercontent.com/trustwallet/assets/master/blockchains/smartchain/assets/" + t.addr + "/logo.png") });
  }
  tokens.sort((a, b) => b.usd - a.usd);
  const out = { ok: true, address, scanned: list.length, heldCount: held.length, filtered, tokens: tokens.slice(0, 50) };
  if (wtAddrCache.size > 200) wtAddrCache.clear();
  wtAddrCache.set(key, { at: Date.now(), data: out });
  return json(request, env, 200, out);
}

// ---------- Edge cache for shared read-only GETs ----------
// 1,000-10,000 visitors must share cached responses instead of each running
// the Worker (free tier = 100k requests/day). Cache API stores the JSON body
// per URL; CORS headers are rebuilt per request. Stale-while-revalidate:

// ===== Red Packet v3: Google/Email sign-in, any-coin funding =====
// Custodial per-packet address: key derived server-side from
// PACKET_MASTER_SECRET (Worker secret only, never in code/frontend/DB).
// Share-link secret is stored AES-GCM encrypted (key from master) so
// only the signed-in owner can recover the link. Packet password is
// PBKDF2-hashed. Secrets never travel in query strings: the share
// link carries the claim secret in the URL fragment only.
const RP3_COVERS = ["crimson", "midnight", "jade", "royal", "onyx", "koi", "panda", "cat", "bem", "rabbit", "beauty", "handsome", "tonmoy", "tapeai"];
const RP3_KNOWN_TOKENS = [
  ["USDT", "0x55d398326f99059ff775485246999027b3197955"],
  ["USDC", "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d"],
  ["BUSD", "0xe9e7cea3dedca5984780bafc599bd69add087d56"],
  ["WBNB", "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c"],
  ["BEM", "0x5ce033b2bfca3af30b3e8c8457deaf776a8b695a"],
  ["CAKE", "0x0e09fabb73bd3ade0a17ecc321fd13a19e81ce82"],
];
const rp3Master = (env) => String(env.PACKET_MASTER_SECRET || "");
const rp3Ready = (env) => rp3Master(env).length >= 32;
const rp3GoogleId = (env) => String(env.GOOGLE_CLIENT_ID || "").trim();
const rp3GoogleSecret = (env) => String(env.GOOGLE_CLIENT_SECRET || "").trim();
const rp3GoogleReady = (env) => !!(rp3GoogleId(env) && rp3GoogleSecret(env));
const rp3EmailReady = (env) => !!env.RESEND_API_KEY;
const rp3Pad = (v) => BigInt(v).toString(16).padStart(64, "0");
const rp3AddrWord = (a) => a.toLowerCase().replace(/^0x/, "").padStart(64, "0");
const rp3B64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const rp3Unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function rp3Tables(env) {
  const stmts = [
    "CREATE TABLE IF NOT EXISTS rp_users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT, provider TEXT, created_at INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS rp_sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS rp_otps (email TEXT PRIMARY KEY, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS rp_oauth_state (state_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS rp_rate (id TEXT PRIMARY KEY, k TEXT NOT NULL, created_at INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS rp_packets_v3 (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, type TEXT NOT NULL, cover TEXT NOT NULL, greeting TEXT, count INTEGER NOT NULL, claimed INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, address TEXT NOT NULL, token_contract TEXT, token_symbol TEXT, token_decimals INTEGER, total_units TEXT, share_units TEXT, password_hash TEXT, password_salt TEXT, secret_hash TEXT NOT NULL, secret_enc TEXT NOT NULL, secret_iv TEXT NOT NULL, created_block INTEGER, expires_at INTEGER, created_at INTEGER NOT NULL, funded_at INTEGER)",
    "CREATE TABLE IF NOT EXISTS rp_claims_v3 (id TEXT PRIMARY KEY, packet_id TEXT NOT NULL, recipient TEXT NOT NULL, amount TEXT, tx_hash TEXT, status TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE(packet_id, recipient))",
  ];
  for (const s of stmts) await env.DB.prepare(s).run();
}
async function rp3RateCheck(env, key, max, windowMs) {
  const row = await env.DB.prepare("SELECT COUNT(*) AS c FROM rp_rate WHERE k = ? AND created_at > ?")
    .bind(key, Date.now() - windowMs).first();
  return !(row && row.c >= max);
}
async function rp3RateRecord(env, key) {
  await env.DB.prepare("INSERT INTO rp_rate (id, k, created_at) VALUES (?, ?, ?)")
    .bind(crypto.randomUUID(), key, Date.now()).run();
}
async function rp3Rate(env, key, max, windowMs) {
  const now = Date.now();
  const row = await env.DB.prepare("SELECT COUNT(*) AS c FROM rp_rate WHERE k = ? AND created_at > ?")
    .bind(key, now - windowMs).first();
  if (row && row.c >= max) return false;
  await env.DB.prepare("INSERT INTO rp_rate (id, k, created_at) VALUES (?, ?, ?)")
    .bind(crypto.randomUUID(), key, now).run();
  return true;
}
const rp3Ip = (req) => req.headers.get("CF-Connecting-IP") || "unknown";
async function rp3IpHash(req) { return (await sha256Hex(rp3Ip(req))).slice(0, 24); }

async function rp3UserByEmail(env, email, name, provider) {
  let u = await env.DB.prepare("SELECT * FROM rp_users WHERE email = ?").bind(email).first();
  if (!u) {
    u = { id: crypto.randomUUID(), email, name: name || email.split("@")[0], provider, created_at: Date.now() };
    await env.DB.prepare("INSERT INTO rp_users (id, email, name, provider, created_at) VALUES (?, ?, ?, ?, ?)")
      .bind(u.id, u.email, u.name, provider, u.created_at).run();
  } else if (name && !u.name) {
    await env.DB.prepare("UPDATE rp_users SET name = ? WHERE id = ?").bind(name, u.id).run();
    u.name = name;
  }
  return u;
}
async function rp3Session(env, userId) {
  const token = randomHex(32);
  const now = Date.now();
  await env.DB.prepare("INSERT INTO rp_sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)")
    .bind(await sha256Hex(token), userId, now + 30 * 86400000, now).run();
  return token;
}
const rp3Cookie = (token) =>
  "rp_session=" + token + "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=" + 30 * 86400;
function rp3JsonCookie(req, env, status, data, token) {
  const res = json(req, env, status, data);
  if (token) res.headers.set("Set-Cookie", rp3Cookie(token));
  return res;
}
async function rp3Auth(req, env) {
  await rp3Tables(env);
  const auth = req.headers.get("Authorization") || "";
  let token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token) {
    const m = (req.headers.get("Cookie") || "").match(/(?:^|;\s*)rp_session=([0-9a-f]{64})/);
    if (m) token = m[1];
  }
  if (!token) return null;
  const s = await env.DB.prepare("SELECT user_id, expires_at FROM rp_sessions WHERE token_hash = ?")
    .bind(await sha256Hex(token)).first();
  if (!s || s.expires_at < Date.now()) return null;
  return env.DB.prepare("SELECT id, email, name, provider, created_at FROM rp_users WHERE id = ?")
    .bind(s.user_id).first();
}
const rp3PublicUser = (u) => u ? { id: u.id, email: u.email, name: u.name || null } : null;

async function rp3Config(req, env) {
  return json(req, env, 200, {
    ok: true,
    google: rp3GoogleReady(env),
    email: rp3EmailReady(env),
    create: rp3Ready(env),
    safeMode: !rp3Ready(env),
  });
}
async function rp3Me(req, env) {
  const u = await rp3Auth(req, env);
  return json(req, env, 200, { ok: true, user: rp3PublicUser(u) });
}
async function rp3Logout(req, env) {
  await rp3Tables(env);
  const m = (req.headers.get("Cookie") || "").match(/(?:^|;\s*)rp_session=([0-9a-f]{64})/);
  if (m) await env.DB.prepare("DELETE FROM rp_sessions WHERE token_hash = ?")
    .bind(await sha256Hex(m[1])).run().catch(() => {});
  const res = json(req, env, 200, { ok: true });
  res.headers.set("Set-Cookie", "rp_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0");
  return res;
}

// --- Google OAuth (authorization code; secret stays server-side) ---
async function rp3GoogleStart(req, env) {
  if (!rp3GoogleReady(env)) return fail(req, env, 503, "Google sign-in is not switched on yet. Use email code.");
  await rp3Tables(env);
  const state = randomHex(24);
  await env.DB.prepare("INSERT INTO rp_oauth_state (state_hash, expires_at) VALUES (?, ?)")
    .bind(await sha256Hex(state), Date.now() + 600000).run();
  const p = new URLSearchParams({
    client_id: rp3GoogleId(env),
    redirect_uri: "https://www.tapescan.online/api/auth/google/callback",
    response_type: "code",
    scope: "openid email profile",
    state,
    prompt: "select_account",
  });
  return Response.redirect("https://accounts.google.com/o/oauth2/v2/auth?" + p.toString(), 302);
}
async function rp3GoogleCallback(req, env) {
  const url = new URL(req.url);
  const code = url.searchParams.get("code") || "";
  const state = url.searchParams.get("state") || "";
  const back = (hash) => Response.redirect("https://www.tapescan.online/" + hash, 302);
  const gerr = url.searchParams.get("error") || "";
  if (gerr) return back("#signin=failed-" + gerr.replace(/[^a-z_]/g, "").slice(0, 24));
  if (!rp3GoogleReady(env) || !code || !state) return back("#signin=failed-nocode");
  await rp3Tables(env);
  const st = await env.DB.prepare("SELECT expires_at FROM rp_oauth_state WHERE state_hash = ?")
    .bind(await sha256Hex(state)).first();
  await env.DB.prepare("DELETE FROM rp_oauth_state WHERE state_hash = ?")
    .bind(await sha256Hex(state)).run().catch(() => {});
  if (!st || st.expires_at < Date.now()) return back("#signin=failed-state");
  try {
    const tokRes = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: rp3GoogleId(env),
        client_secret: rp3GoogleSecret(env),
        redirect_uri: "https://www.tapescan.online/api/auth/google/callback",
        grant_type: "authorization_code",
      }).toString(),
    });
    const tok = await tokRes.json();
    if (!tok.access_token) { console.error("google token error", tok.error || tokRes.status); return back("#signin=failed-" + String(tok.error || "token").replace(/[^a-z_]/g, "").slice(0, 24)); }
    const infoRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
      headers: { Authorization: "Bearer " + tok.access_token },
    });
    const info = await infoRes.json();
    const email = String(info.email || "").toLowerCase();
    if (!email || info.email_verified === false) return back("#signin=failed-email");
    const user = await rp3UserByEmail(env, email, String(info.name || "").slice(0, 60), "google");
    const token = await rp3Session(env, user.id);
    // Response.redirect() headers are immutable in Workers; build fresh.
    return new Response(null, { status: 302, headers: {
      Location: "https://www.tapescan.online/#signin=ok",
      "Set-Cookie": rp3Cookie(token),
      "Cache-Control": "no-store",
    } });
  } catch (e) { console.error("google callback", String(e && e.message || e)); return back("#signin=failed-error"); }
}

// --- Email OTP via Resend ---
const rp3OtpHash = async (env, email, code) =>
  sha256Hex("rp3-otp:" + email + ":" + code + ":" + (rp3Master(env) || env.RESEND_API_KEY || ""));
async function rp3OtpSend(req, env) {
  if (!rp3EmailReady(env)) return fail(req, env, 503, "Email sign-in is not switched on yet.");
  const body = await readBody(req);
  const email = String((body && body.email) || "").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 120)
    return fail(req, env, 400, "Write a valid email address.");
  await rp3Tables(env);
  const ipKey = "otp-ip:" + (await rp3IpHash(req));
  if (!(await rp3RateCheck(env, "otp:" + email, 5, 3600000)) ||
      !(await rp3RateCheck(env, ipKey, 20, 3600000)))
    return fail(req, env, 429, "Too many codes. Wait a bit, then try again.");
  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");
  await env.DB.prepare(
    "INSERT INTO rp_otps (email, code_hash, expires_at, attempts, created_at) VALUES (?, ?, ?, 0, ?) " +
    "ON CONFLICT(email) DO UPDATE SET code_hash = excluded.code_hash, expires_at = excluded.expires_at, attempts = 0, created_at = excluded.created_at")
    .bind(email, await rp3OtpHash(env, email, code), Date.now() + 600000, Date.now()).run();
  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + env.RESEND_API_KEY,
      "Content-Type": "application/json",
      "Idempotency-Key": crypto.randomUUID(),
    },
    body: JSON.stringify({
      from: "TapeScan <login@mail.tapescan.online>",
      to: [email],
      subject: code + " is your TapeScan sign-in code",
      text: "Your TapeScan sign-in code is " + code + ". It expires in 10 minutes.\n\nIf you did not ask for this, ignore this email.",
      html: "<div style=\"font-family:system-ui,sans-serif;padding:24px\"><h2 style=\"margin:0 0 8px\">TapeScan sign-in</h2><p>Your code is</p><p style=\"font-size:34px;font-weight:800;letter-spacing:6px;margin:12px 0\">" + code + "</p><p style=\"color:#666\">Expires in 10 minutes. If you did not ask for this, ignore this email.</p></div>",
    }),
  });
  if (!r.ok) { const e = await r.json().catch(() => ({})); return fail(req, env, 502, "Could not send the code: " + String(e.message || e.name || r.status).slice(0, 140)); }
  await rp3RateRecord(env, "otp:" + email);
  await rp3RateRecord(env, ipKey);
  return json(req, env, 200, { ok: true, sent: true });
}
async function rp3OtpVerify(req, env) {
  const body = await readBody(req);
  const email = String((body && body.email) || "").trim().toLowerCase();
  const code = String((body && body.code) || "").trim();
  if (!email || !/^\d{6}$/.test(code)) return fail(req, env, 400, "Write the 6-digit code.");
  await rp3Tables(env);
  const row = await env.DB.prepare("SELECT * FROM rp_otps WHERE email = ?").bind(email).first();
  if (!row || row.expires_at < Date.now()) return fail(req, env, 400, "Code expired. Ask for a new one.");
  if (row.attempts >= 5) return fail(req, env, 429, "Too many tries. Ask for a new code.");
  await env.DB.prepare("UPDATE rp_otps SET attempts = attempts + 1 WHERE email = ?").bind(email).run();
  if (!timingSafeEqual(await rp3OtpHash(env, email, code), row.code_hash))
    return fail(req, env, 401, "Wrong code.");
  await env.DB.prepare("DELETE FROM rp_otps WHERE email = ?").bind(email).run();
  const user = await rp3UserByEmail(env, email, null, "email");
  const token = await rp3Session(env, user.id);
  return rp3JsonCookie(req, env, 200, { ok: true, user: rp3PublicUser(user) }, token);
}

// --- Custodial packet keys (derived, never stored) ---
async function rp3PacketPriv(env, packetId) {
  let priv = bytesToHex(await hmacSha256(enc.encode(rp3Master(env)), enc.encode("tapescan-rp-v3:" + packetId)));
  if (BigInt("0x" + priv) >= SECP_N || BigInt("0x" + priv) === 0n)
    priv = bytesToHex(await hmacSha256(enc.encode(rp3Master(env)), enc.encode("tapescan-rp-v3b:" + packetId)));
  return priv;
}
async function rp3EncKey(env) {
  const raw = await crypto.subtle.digest("SHA-256", enc.encode("tapescan-rp-enc:" + rp3Master(env)));
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function rp3EncryptSecret(env, secret) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await rp3EncKey(env), enc.encode(secret));
  return { enc: rp3B64(ct), iv: rp3B64(iv) };
}
async function rp3DecryptSecret(env, row) {
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: rp3Unb64(row.secret_iv) }, await rp3EncKey(env), rp3Unb64(row.secret_enc));
  return new TextDecoder().decode(pt);
}
const rp3ShareLink = (row, secret) => "https://www.tapescan.online/#p=" + row.id + "." + secret;
function rp3Fmt(units, dec) {
  if (units == null) return null;
  const v = BigInt(units), d = BigInt(dec || 18);
  const whole = v / 10n ** d, frac = (v % 10n ** d).toString().padStart(Number(d), "0").replace(/0+$/, "");
  return frac ? whole + "." + frac.slice(0, 6) : whole.toString();
}
function rp3PublicPacket(row) {
  return {
    id: row.id, type: row.type, cover: row.cover, greeting: row.greeting,
    count: row.count, claimed: row.claimed, status: row.status,
    address: row.address, tokenSymbol: row.token_symbol,
    tokenDecimals: row.token_decimals,
    total: rp3Fmt(row.total_units, row.token_decimals),
    share: rp3Fmt(row.share_units, row.token_decimals),
    needsPassword: row.type === "password",
    expiresAt: row.expires_at, createdAt: row.created_at,
  };
}

async function rp3Create(req, env) {
  const user = await rp3Auth(req, env);
  if (!user) return fail(req, env, 401, "Sign in first.");
  if (!rp3Ready(env)) return fail(req, env, 503, "Red packets are in safe mode — setup is not finished yet.");
  const body = await readBody(req);
  if (!body) return fail(req, env, 400, "Invalid request.");
  const count = Number(body.count);
  const type = body.type === "password" ? "password" : "regular";
  const cover = RP3_COVERS.includes(body.cover) ? body.cover : "crimson";
  const greeting = String(body.greeting || "").trim().slice(0, 80) || "Best wishes!";
  const password = String(body.password || "");
  if (!Number.isInteger(count) || count < 1 || count > 500)
    return fail(req, env, 400, "Packets must be 1-500.");
  if (type === "password" && (password.length < 4 || password.length > 64))
    return fail(req, env, 400, "Password must be 4-64 characters.");
  await rp3Tables(env);
  if (!(await rp3Rate(env, "create:" + user.id, 30, 86400000)))
    return fail(req, env, 429, "Too many packets today.");
  const id = randomHex(8);
  const priv = await rp3PacketPriv(env, id);
  const address = relayerAddress(priv);
  const secret = randomHex(16);
  const sealed = await rp3EncryptSecret(env, secret);
  const salt = type === "password" ? randomHex(16) : null;
  let createdBlock = null;
  try { createdBlock = Number(BigInt(await rpRpcCall(56, "eth_blockNumber", []))); } catch {}
  const row = {
    id, owner_id: user.id, type, cover, greeting, count, claimed: 0,
    status: "awaiting", address, token_contract: null, token_symbol: null,
    token_decimals: null, total_units: null, share_units: null,
    password_hash: type === "password" ? await hashPassword(password, salt) : null,
    password_salt: salt, secret_hash: await sha256Hex(id + ":" + secret),
    secret_enc: sealed.enc, secret_iv: sealed.iv,
    created_block: createdBlock, expires_at: null, created_at: Date.now(), funded_at: null,
  };
  await env.DB.prepare(
    "INSERT INTO rp_packets_v3 (id, owner_id, type, cover, greeting, count, claimed, status, address, token_contract, token_symbol, token_decimals, total_units, share_units, password_hash, password_salt, secret_hash, secret_enc, secret_iv, created_block, expires_at, created_at, funded_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
    .bind(row.id, row.owner_id, row.type, row.cover, row.greeting, row.count, 0, row.status, row.address,
      null, null, null, null, null, row.password_hash, row.password_salt, row.secret_hash,
      row.secret_enc, row.secret_iv, row.created_block, null, row.created_at, null).run();
  return json(req, env, 201, { ok: true, packet: rp3PublicPacket(row), shareLink: rp3ShareLink(row, secret) });
}

async function rp3TokenMeta(contract) {
  let symbol = "TOKEN", decimals = 18;
  try {
    const d = await rpEthCall(56, contract, "0x313ce567");
    if (d) decimals = Number(BigInt(d));
  } catch {}
  try {
    const s = await rpEthCall(56, contract, "0x95d89b41");
    if (s && s.length >= 130) {
      const len = Number(BigInt("0x" + s.slice(66, 130)));
      const bytes = hexToBytes(s.slice(130, 130 + len * 2));
      symbol = new TextDecoder().decode(bytes).replace(/[^\x20-\x7E]/g, "").slice(0, 12) || symbol;
    } else if (s && s.length === 66) {
      symbol = new TextDecoder().decode(hexToBytes(s.slice(2))).replace(/\0/g, "").slice(0, 12) || symbol;
    }
  } catch {}
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) decimals = 18;
  return { symbol, decimals };
}
async function rp3TokenBalance(contract, address) {
  const r = await rpEthCall(56, contract, "0x70a08231" + rp3AddrWord(address));
  return r ? BigInt(r) : 0n;
}
async function rp3GasPrice() {
  try {
    const gp = BigInt(await rpRpcCall(56, "eth_gasPrice", []));
    return gp > 0n ? gp : 50000000n;
  } catch { return 50000000n; }
}
async function rp3SendTx(priv, to, value, data, gasLimit) {
  const from = relayerAddress(priv);
  const nonce = BigInt(await rpRpcCall(56, "eth_getTransactionCount", [from, "pending"]));
  const gasPrice = (await rp3GasPrice()) * 120n / 100n;
  let gas = BigInt(gasLimit);
  try {
    const est = BigInt(await rpRpcCall(56, "eth_estimateGas",
      [{ from, to, value: "0x" + value.toString(16), data }]));
    if (est > 0n) gas = est * 130n / 100n;
  } catch {}
  const raw = await signLegacyTx(priv, { nonce, gasPrice, gas, to, value, data, chainId: 56 });
  const txHash = await rpRpcCall(56, "eth_sendRawTransaction", [raw]);
  for (let i = 0; i < 20; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    try {
      const rc = await rpRpcCall(56, "eth_getTransactionReceipt", [txHash]);
      if (rc) {
        if (rc.status === "0x0") throw new Error("Transaction failed on-chain.");
        return txHash;
      }
    } catch (e) { if (String(e.message || "").includes("failed on-chain")) throw e; }
  }
  return txHash; // submitted; receipt slow
}
async function rp3RelayerTopUp(env, address, needWei) {
  if (!env.RELAYER_PRIVATE_KEY || env.RELAYER_ENABLED === "0") return false;
  const cap = 2000000000000000n; // 0.002 BNB max per top-up
  const amount = needWei > cap ? cap : needWei;
  const bal = BigInt(await rpRpcCall(56, "eth_getBalance", [address, "latest"]));
  if (bal >= needWei) return true;
  await rp3SendTx(String(env.RELAYER_PRIVATE_KEY).replace(/^0x/, ""), address, amount - bal > 0n ? amount - bal : amount, "0x", 21000);
  return true;
}

async function rp3Verify(req, env) {
  const user = await rp3Auth(req, env);
  if (!user) return fail(req, env, 401, "Sign in first.");
  if (!rp3Ready(env)) return fail(req, env, 503, "Red packets are in safe mode — setup is not finished yet.");
  const body = await readBody(req);
  const id = String((body && body.id) || "");
  await rp3Tables(env);
  const row = await env.DB.prepare("SELECT * FROM rp_packets_v3 WHERE id = ?").bind(id).first();
  if (!row || row.owner_id !== user.id) return fail(req, env, 404, "Packet not found.");
  if (row.status === "active" || row.status === "done")
    return json(req, env, 200, { ok: true, packet: rp3PublicPacket(row), already: true });
  if (row.status === "refunded" || row.status === "expired")
    return fail(req, env, 400, "This packet is closed.");
  const bnbBal = BigInt(await rpRpcCall(56, "eth_getBalance", [row.address, "latest"]));
  const gasPrice = await rp3GasPrice();
  // Find the funded token: explicit contract, known tokens, then logs.
  let found = null;
  const candidates = [];
  const explicit = String((body && body.tokenContract) || "").trim().toLowerCase();
  if (explicit && isAddr(explicit)) candidates.push([null, explicit]);
  for (const [sym, addr] of RP3_KNOWN_TOKENS) candidates.push([sym, addr]);
  for (const [sym, addr] of candidates) {
    try {
      const bal = await rp3TokenBalance(addr, row.address);
      if (bal > 0n) { found = { contract: addr, symbol: sym, balance: bal }; break; }
    } catch {}
  }
  if (!found) {
    try {
      const latest = Number(BigInt(await rpRpcCall(56, "eth_blockNumber", [])));
      const from = Math.max(row.created_block || latest - 20000, latest - 20000);
      const transferTopic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
      for (let start = from; start <= latest && !found; start += 2000) {
        const logs = await rpRpcCall(56, "eth_getLogs", [{
          fromBlock: "0x" + start.toString(16),
          toBlock: "0x" + Math.min(start + 1999, latest).toString(16),
          topics: [transferTopic, null, "0x" + rp3AddrWord(row.address)],
        }]);
        for (const log of logs || []) {
          const bal = await rp3TokenBalance(log.address, row.address).catch(() => 0n);
          if (bal > 0n) { found = { contract: log.address.toLowerCase(), symbol: null, balance: bal }; break; }
        }
      }
    } catch {}
  }
  const now = Date.now();
  if (found) {
    const meta = await rp3TokenMeta(found.contract);
    const share = found.balance / BigInt(row.count);
    if (share === 0n) return fail(req, env, 400, "Amount is too small to split into " + row.count + " packets.");
    const gasNeed = BigInt(row.count) * 70000n * gasPrice * 150n / 100n;
    let status = "active";
    if (bnbBal < gasNeed) {
      const topped = await rp3RelayerTopUp(env, row.address, gasNeed).catch(() => false);
      if (!topped) status = "needs_gas";
    }
    await env.DB.prepare(
      "UPDATE rp_packets_v3 SET status = ?, token_contract = ?, token_symbol = ?, token_decimals = ?, total_units = ?, share_units = ?, expires_at = ?, funded_at = ? WHERE id = ?")
      .bind(status, found.contract, found.symbol || meta.symbol, meta.decimals,
        found.balance.toString(), share.toString(), now + 7 * 86400000, now, id).run();
    const fresh = await env.DB.prepare("SELECT * FROM rp_packets_v3 WHERE id = ?").bind(id).first();
    return json(req, env, 200, {
      ok: true, packet: rp3PublicPacket(fresh),
      gasNeededBnb: status === "needs_gas" ? rp3Fmt(gasNeed.toString(), 18) : null,
      note: status === "needs_gas"
        ? "Token received. Send a little BNB to the same address for claim gas, then verify again."
        : "Packet is live. Share the link.",
    });
  }
  // Native BNB packet: keep a gas reserve inside the packet.
  const reserve = BigInt(row.count) * 21000n * gasPrice * 200n / 100n;
  if (bnbBal > reserve) {
    const distributable = bnbBal - reserve;
    const share = distributable / BigInt(row.count);
    if (share === 0n) return fail(req, env, 400, "Amount is too small to split into " + row.count + " packets.");
    await env.DB.prepare(
      "UPDATE rp_packets_v3 SET status = 'active', token_contract = NULL, token_symbol = 'BNB', token_decimals = 18, total_units = ?, share_units = ?, expires_at = ?, funded_at = ? WHERE id = ?")
      .bind(distributable.toString(), share.toString(), now + 7 * 86400000, now, id).run();
    const fresh = await env.DB.prepare("SELECT * FROM rp_packets_v3 WHERE id = ?").bind(id).first();
    return json(req, env, 200, { ok: true, packet: rp3PublicPacket(fresh), note: "Packet is live. Share the link." });
  }
  return json(req, env, 200, {
    ok: true, packet: rp3PublicPacket(row), funded: false,
    note: "Nothing received yet. Send any BNB Chain coin to the packet address, wait a few seconds, then verify again.",
  });
}

async function rp3PacketInfo(req, env) {
  const id = new URL(req.url).searchParams.get("id") || "";
  if (!/^[0-9a-f]{16}$/.test(id)) return fail(req, env, 400, "Invalid packet.");
  await rp3Tables(env);
  const row = await env.DB.prepare("SELECT * FROM rp_packets_v3 WHERE id = ?").bind(id).first();
  if (!row) return fail(req, env, 404, "Packet not found.");
  return json(req, env, 200, { ok: true, packet: rp3PublicPacket(row) });
}
async function rp3MyPackets(req, env) {
  const user = await rp3Auth(req, env);
  if (!user) return fail(req, env, 401, "Sign in first.");
  await rp3Tables(env);
  const { results } = await env.DB.prepare(
    "SELECT * FROM rp_packets_v3 WHERE owner_id = ? ORDER BY created_at DESC LIMIT 50").bind(user.id).all();
  const packets = [];
  for (const row of results || []) {
    let shareLink = null;
    if (rp3Ready(env)) {
      try { shareLink = rp3ShareLink(row, await rp3DecryptSecret(env, row)); } catch {}
    }
    packets.push({ ...rp3PublicPacket(row), shareLink });
  }
  return json(req, env, 200, { ok: true, packets });
}

async function rp3Claim(req, env) {
  if (!rp3Ready(env)) return fail(req, env, 503, "Red packets are in safe mode — setup is not finished yet.");
  const body = await readBody(req);
  if (!body) return fail(req, env, 400, "Invalid request.");
  const id = String(body.id || "");
  const recipient = String(body.recipient || "").trim().toLowerCase();
  const secret = String(body.secret || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (!/^[0-9a-f]{16}$/.test(id)) return fail(req, env, 400, "Invalid packet link.");
  if (!isAddr(recipient)) return fail(req, env, 400, "Paste a valid BNB Chain wallet address.");
  if (!/^[0-9a-f]{32}$/.test(secret)) return fail(req, env, 400, "This claim link is incomplete. Ask the sender for the full link.");
  await rp3Tables(env);
  if (!(await rp3Rate(env, "claim:" + id + ":" + (await rp3IpHash(req)), 20, 3600000)))
    return fail(req, env, 429, "Too many tries. Wait a little.");
  const row = await env.DB.prepare("SELECT * FROM rp_packets_v3 WHERE id = ?").bind(id).first();
  if (!row) return fail(req, env, 404, "Packet not found.");
  if (!timingSafeEqual(await sha256Hex(id + ":" + secret), row.secret_hash))
    return fail(req, env, 403, "This claim link is not valid.");
  if (row.type === "password") {
    if (!password) return fail(req, env, 400, "This packet needs its password.");
    if (!timingSafeEqual(await hashPassword(password, row.password_salt), row.password_hash))
      return fail(req, env, 403, "Wrong password.");
  }
  if (row.status === "done" || row.claimed >= row.count)
    return fail(req, env, 400, "All packets have been claimed.");
  if (row.status !== "active") return fail(req, env, 400, "This packet is not live yet.");
  if (row.expires_at && Date.now() > row.expires_at) return fail(req, env, 400, "This packet has expired.");
  if (recipient === row.address.toLowerCase()) return fail(req, env, 400, "Use your own wallet address.");
  // Reserve first: unique recipient + pending count guard.
  const pending = await env.DB.prepare(
    "SELECT COUNT(*) AS c FROM rp_claims_v3 WHERE packet_id = ? AND status IN ('pending','done')").bind(id).first();
  if (pending && pending.c >= row.count) return fail(req, env, 400, "All packets have been claimed.");
  const claimId = crypto.randomUUID();
  const isLast = (pending ? pending.c : 0) === row.count - 1;
  const amount = isLast
    ? BigInt(row.total_units) - BigInt(row.share_units) * BigInt(row.count - 1)
    : BigInt(row.share_units);
  try {
    await env.DB.prepare(
      "INSERT INTO rp_claims_v3 (id, packet_id, recipient, amount, tx_hash, status, created_at) VALUES (?, ?, ?, ?, NULL, 'pending', ?)")
      .bind(claimId, id, recipient, amount.toString(), Date.now()).run();
  } catch { return fail(req, env, 400, "This address already claimed this packet."); }
  try {
    const priv = await rp3PacketPriv(env, id);
    let txHash;
    if (row.token_contract) {
      const gasNeed = 70000n * (await rp3GasPrice()) * 150n / 100n;
      const bal = BigInt(await rpRpcCall(56, "eth_getBalance", [row.address, "latest"]));
      if (bal < gasNeed) await rp3RelayerTopUp(env, row.address, gasNeed).catch(() => false);
      const data = "0xa9059cbb" + rp3AddrWord(recipient) + rp3Pad(amount);
      txHash = await rp3SendTx(priv, row.token_contract, 0n, data, 70000);
    } else {
      txHash = await rp3SendTx(priv, recipient, amount, "0x", 21000);
    }
    await env.DB.prepare("UPDATE rp_claims_v3 SET status = 'done', tx_hash = ? WHERE id = ?")
      .bind(txHash, claimId).run();
    const claimed = row.claimed + 1;
    await env.DB.prepare("UPDATE rp_packets_v3 SET claimed = ?, status = ? WHERE id = ?")
      .bind(claimed, claimed >= row.count ? "done" : "active", id).run();
    return json(req, env, 200, {
      ok: true, amount: rp3Fmt(amount.toString(), row.token_decimals),
      symbol: row.token_symbol, txHash,
      explorer: "https://bscscan.com/tx/" + txHash,
    });
  } catch (e) {
    await env.DB.prepare("DELETE FROM rp_claims_v3 WHERE id = ? AND status = 'pending'")
      .bind(claimId).run().catch(() => {});
    return fail(req, env, 502, "Claim could not be sent. Try again in a minute.");
  }
}

async function rp3Refund(req, env) {
  const user = await rp3Auth(req, env);
  if (!user) return fail(req, env, 401, "Sign in first.");
  if (!rp3Ready(env)) return fail(req, env, 503, "Red packets are in safe mode — setup is not finished yet.");
  const body = await readBody(req);
  const id = String((body && body.id) || "");
  const to = String((body && body.to) || "").trim().toLowerCase();
  if (!isAddr(to)) return fail(req, env, 400, "Paste your refund wallet address.");
  await rp3Tables(env);
  const row = await env.DB.prepare("SELECT * FROM rp_packets_v3 WHERE id = ?").bind(id).first();
  if (!row || row.owner_id !== user.id) return fail(req, env, 404, "Packet not found.");
  const expired = row.expires_at && Date.now() > row.expires_at;
  if (row.status === "active" && !expired)
    return fail(req, env, 400, "Refund opens after the packet expires (7 days).");
  if (row.status === "refunded") return fail(req, env, 400, "Already refunded.");
  const priv = await rp3PacketPriv(env, id);
  const txs = [];
  try {
    if (row.token_contract) {
      const bal = await rp3TokenBalance(row.token_contract, row.address);
      if (bal > 0n) {
        const gasNeed = 70000n * (await rp3GasPrice()) * 150n / 100n;
        const bnb = BigInt(await rpRpcCall(56, "eth_getBalance", [row.address, "latest"]));
        if (bnb < gasNeed) await rp3RelayerTopUp(env, row.address, gasNeed).catch(() => false);
        txs.push(await rp3SendTx(priv, row.token_contract, 0n,
          "0xa9059cbb" + rp3AddrWord(to) + rp3Pad(bal), 70000));
      }
    }
    const bnb = BigInt(await rpRpcCall(56, "eth_getBalance", [row.address, "latest"]));
    const gasCost = 21000n * (await rp3GasPrice()) * 150n / 100n;
    if (bnb > gasCost) txs.push(await rp3SendTx(priv, to, bnb - gasCost, "0x", 21000));
    if (!txs.length) return fail(req, env, 400, "Nothing left to refund.");
    await env.DB.prepare("UPDATE rp_packets_v3 SET status = 'refunded' WHERE id = ?").bind(id).run();
    return json(req, env, 200, { ok: true, txHashes: txs });
  } catch { return fail(req, env, 502, "Refund could not be sent. Try again."); }
}

// serve stale inside the SWR window, refresh in the background via waitUntil.
// Per-wallet/private endpoints are NOT listed here and stay no-store.
const SHARED_CACHE = {
  "/api/nft-activity": 10,   // collection stats floor/listed/best offer
  "/api/nft-gallery": 10,    // listed NFT grid
  "/api/nft-unlisted": 30,   // expensive scan, mem/D1 cache behind it
  "/api/nft-meta": 15,
  "/api/nft-search": 15,
  "/api/holders": 30,
  "/api/board": 15,
  "/api/health": 30,
};
const SWR_SECONDS = 30;
async function sharedCached(request, env, ctx, pathname, produce) {
  const smax = SHARED_CACHE[pathname];
  const cacheCtl = "public, s-maxage=" + smax + ", stale-while-revalidate=" + SWR_SECONDS;
  const rebuild = (body, state) => new Response(body, {
    status: 200,
    headers: { "Content-Type": "application/json", "Cache-Control": cacheCtl, "X-TapeScan-Cache": state, ...corsHeaders(request, env) },
  });
  if (typeof caches === "undefined" || !caches.default) {
    const res = await produce();
    if (res.status !== 200) return res;
    return rebuild(await res.text(), "BYPASS");
  }
  const cache = caches.default;
  const key = new Request(new URL(request.url).toString(), { method: "GET" });
  const refresh = async () => {
    const res = await produce();
    if (res.status !== 200) return null;
    const body = await res.text();
    const stored = new Response(body, {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "public, s-maxage=" + (smax + SWR_SECONDS),
        "X-Ts-Cached-At": String(Date.now()),
      },
    });
    try { await cache.put(key, stored); } catch {}
    return body;
  };
  let hit = null;
  try { hit = await cache.match(key); } catch {}
  if (hit) {
    const cachedAt = Number(hit.headers.get("X-Ts-Cached-At") || 0);
    const age = cachedAt ? (Date.now() - cachedAt) / 1000 : Infinity;
    const body = await hit.text();
    if (age <= smax) return rebuild(body, "HIT");
    if (age <= smax + SWR_SECONDS) {
      if (ctx && ctx.waitUntil) ctx.waitUntil(refresh().catch(() => {}));
      return rebuild(body, "STALE");
    }
  }
  const body = await refresh();
  if (body == null) return produce(); // upstream error: pass through uncached
  return rebuild(body, "MISS");
}

export async function handleRequest(request, env, ctx) {
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders(request, env) });
  const { pathname } = new URL(request.url);
  const method = request.method;

  if (pathname === "/api/health" && method === "GET")
    return json(request, env, 200, { ok: true, service: "tapesob-api", rooms: ROOMS });
  if (pathname === "/api/register" && method === "POST") return register(request, env);
  if (pathname === "/api/login" && method === "POST") return login(request, env);
  if (pathname === "/api/me" && method === "GET") return me(request, env);
  if (pathname === "/api/wallet" && method === "POST") return saveWallet(request, env);
  if (pathname === "/api/avatar" && method === "POST") return saveAvatar(request, env);

  if (pathname === "/api/users/search" && method === "GET") return searchUsers(request, env);
  if (pathname === "/api/nft" && method === "GET") return getNfts(request, env);
  if (pathname === "/api/nft-meta" && method === "GET") return sharedCached(request, env, ctx, pathname, () => getNftMeta(request, env));
  if (pathname === "/api/nft-gallery" && method === "GET") return sharedCached(request, env, ctx, pathname, () => getNftGallery(request, env, ctx));
  if (pathname === "/api/nft-unlisted" && method === "GET") return sharedCached(request, env, ctx, pathname, () => getNftUnlisted(request, env));
  if (pathname === "/api/nft-search" && method === "GET") return sharedCached(request, env, ctx, pathname, () => searchNfts(request, env));
  if (pathname === "/api/nft-activity" && method === "GET") return sharedCached(request, env, ctx, pathname, () => getNftActivity(request, env, ctx));
  if (pathname === "/api/holders" && method === "GET") return sharedCached(request, env, ctx, pathname, () => getHolders(request, env, ctx));
  if (pathname === "/api/wallet-tokens" && method === "GET") return getWalletTokens(request, env);
  if (pathname === "/api/board" && method === "GET") return sharedCached(request, env, ctx, pathname, () => getBoard(request, env));
  if (pathname === "/api/market/buy" && method === "POST") return marketProxy(request, env, "/api/gallery/buy", false);
  if (pathname === "/api/market/list" && method === "POST") return marketProxy(request, env, "/api/portfolio/list", true);
  if (pathname === "/api/market/list-confirm" && method === "POST") return marketListConfirm(request, env);
  if (pathname === "/api/market/delist" && method === "POST") return marketProxy(request, env, "/api/portfolio/delist", false);
  if (pathname === "/api/market/delist-confirm" && method === "POST") return marketDelistConfirm(request, env);
  if (pathname === "/api/rp/config" && method === "GET") return rp3Config(request, env);
  if (pathname === "/api/rp/me" && method === "GET") return rp3Me(request, env);
  if (pathname === "/api/rp/logout" && method === "POST") return rp3Logout(request, env);
  if (pathname === "/api/auth/google" && method === "GET") return rp3GoogleStart(request, env);
  if (pathname === "/api/auth/google/callback" && method === "GET") return rp3GoogleCallback(request, env);
  if (pathname === "/api/auth/otp/send" && method === "POST") return rp3OtpSend(request, env);
  if (pathname === "/api/auth/otp/verify" && method === "POST") return rp3OtpVerify(request, env);
  if (pathname === "/api/rp/create" && method === "POST") return rp3Create(request, env);
  if (pathname === "/api/rp/verify" && method === "POST") return rp3Verify(request, env);
  if (pathname === "/api/rp/packet" && method === "GET") return rp3PacketInfo(request, env);
  if (pathname === "/api/rp/my" && method === "GET") return rp3MyPackets(request, env);
  if (pathname === "/api/rp/claim" && method === "POST") return rp3Claim(request, env);
  if (pathname === "/api/rp/refund" && method === "POST") return rp3Refund(request, env);
  if (pathname === "/api/packet" && method === "POST") return createPacketRecord(request, env);
  if (pathname === "/api/packet" && method === "GET") return getPacketRecord(request, env);
  if (pathname === "/api/packet/claim" && method === "POST") return recordPacketClaim(request, env);
  if (pathname === "/api/packet/gasless-claim" && method === "POST") return fail(request, env, 410, "Old red packet links are retired for security. Ask the sender for a new packet.");
  if (pathname === "/api/packet/gasless-commit" && method === "POST") return gaslessCommit(request, env);
  if (pathname === "/api/packet/gasless-reveal" && method === "POST") return gaslessReveal(request, env);
  if (pathname === "/api/nftgift/gasless-claim" && method === "POST") return nftGiftGaslessClaim(request, env);
  if (pathname === "/api/gift-history" && method === "POST") return saveGiftHistory(request, env);
  if (pathname === "/api/history" && method === "GET") return getGiftHistory(request, env);
  const dmMatch = pathname.match(/^\/api\/dm\/([a-z0-9_]{3,20})$/);
  if (dmMatch) {
    if (method === "GET") return getDm(request, env, dmMatch[1]);
    if (method === "POST") return postDm(request, env, dmMatch[1]);
  }
  const chatMatch = pathname.match(/^\/api\/chat\/([a-z0-9-]+)$/);
  if (chatMatch) {
    const room = chatMatch[1];
    if (!ROOMS.includes(room)) return fail(request, env, 404, "Unknown chat room.");
    if (method === "GET") return getChat(request, env, room);
    if (method === "POST") return postChat(request, env, room);
  }
  return fail(request, env, 404, "Not found.");
}

export default {
  async fetch(request, env, ctx) {
    try {
      return await handleRequest(request, env, ctx);
    } catch (err) {
      return json(request, env, 500, { ok: false, error: "Server error." });
    }
  },
};
