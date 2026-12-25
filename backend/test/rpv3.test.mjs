// Local test: real SQLite (node:sqlite) as D1 + mocked Resend/BSC RPC.
import { DatabaseSync } from "node:sqlite";
import { handleRequest } from "../src/worker.js";

const db = new DatabaseSync(":memory:");
class Stmt {
  constructor(sql) { this.sql = sql; this.args = []; }
  bind(...a) { this.args = a; return this; }
  async first() { return db.prepare(this.sql).get(...this.args) || null; }
  async all() { return { results: db.prepare(this.sql).all(...this.args) }; }
  async run() { db.prepare(this.sql).run(...this.args); return { success: true }; }
}
// existing tables referenced by rp3Tables only; create sessions/users not needed
let otpCode = null, sentTxs = [];
const USDT = "0x55d398326f99059ff775485246999027b3197955";
globalThis.fetch = async (url, init = {}) => {
  const u = String(url);
  if (u.includes("api.resend.com")) {
    otpCode = JSON.parse(init.body).subject.split(" ")[0];
    return new Response(JSON.stringify({ id: "test" }), { status: 200 });
  }
  if (u.includes("bsc") || u.includes("publicnode") || u.includes("binance.org")) {
    const { method, params } = JSON.parse(init.body);
    let result = "0x0";
    if (method === "eth_blockNumber") result = "0x1000";
    else if (method === "eth_gasPrice") result = "0x2faf080";
    else if (method === "eth_getBalance") result = "0x0";
    else if (method === "eth_getTransactionCount") result = "0x0";
    else if (method === "eth_estimateGas") result = "0x11170";
    else if (method === "eth_sendRawTransaction") { sentTxs.push(params[0]); result = "0x" + "ab".repeat(32); }
    else if (method === "eth_getTransactionReceipt") result = { status: "0x1" };
    else if (method === "eth_getLogs") result = [];
    else if (method === "eth_call") {
      const { to, data } = params[0];
      if (data.startsWith("0x70a08231")) // balanceOf: 100 USDT only on USDT
        result = "0x" + (to.toLowerCase() === USDT ? (100n * 10n ** 18n) : 0n).toString(16).padStart(64, "0");
      else if (data.startsWith("0x313ce567")) result = "0x" + (18).toString(16).padStart(64, "0");
      else if (data.startsWith("0x95d89b41")) {
        const sym = Buffer.from("USDT").toString("hex").padEnd(64, "0");
        result = "0x" + (32).toString(16).padStart(64, "0") + (4).toString(16).padStart(64, "0") + sym;
      }
    }
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 });
  }
  throw new Error("unexpected fetch " + u);
};

const env = {
  DB: { prepare: (s) => new Stmt(s) },
  ALLOWED_ORIGINS: "https://www.tapescan.online",
  RESEND_API_KEY: "re_test",
  GOOGLE_CLIENT_ID: "test-client",
  // GOOGLE_CLIENT_SECRET intentionally missing -> google off
  PACKET_MASTER_SECRET: "test-master-secret-at-least-32-chars-long!!",
  RELAYER_PRIVATE_KEY: "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
};
let cookie = "";
const call = async (method, path, body) => {
  const res = await handleRequest(new Request("https://www.tapescan.online" + path, {
    method, headers: { "Content-Type": "application/json", Origin: "https://www.tapescan.online", Cookie: cookie },
    body: body ? JSON.stringify(body) : undefined,
  }), env);
  const sc = res.headers.get("Set-Cookie");
  if (sc) cookie = sc.split(";")[0];
  return { status: res.status, data: await res.json().catch(() => null), headers: res.headers };
};
let pass = 0, fail = 0;
const check = (n, c, x = "") => { c ? pass++ : fail++; console.log(c ? "PASS" : "FAIL", n, x); };

let r = await call("GET", "/api/rp/config");
check("config google off (no secret), email+create on", r.data.google === false && r.data.email && r.data.create, JSON.stringify(r.data));
r = await call("GET", "/api/auth/google");
check("google start 503 without secret", r.status === 503);
r = await call("POST", "/api/auth/otp/send", { email: "tonmoy@test.com" });
check("otp sent via Resend mock", r.status === 200 && /^\d{6}$/.test(otpCode), otpCode);
r = await call("POST", "/api/auth/otp/verify", { email: "tonmoy@test.com", code: "000000" === otpCode ? "111111" : "000000" });
check("otp wrong 401", r.status === 401);
r = await call("POST", "/api/auth/otp/verify", { email: "tonmoy@test.com", code: otpCode });
check("otp verify + cookie session", r.status === 200 && !!r.data.user && cookie.startsWith("rp_session="));
r = await call("GET", "/api/rp/me");
check("me via cookie", r.data.user.email === "tonmoy@test.com");

r = await call("POST", "/api/rp/create", { count: 4, type: "password", cover: "jade", greeting: "Good luck!", password: "moon123" });
check("create packet + address + fragment link", r.status === 201 && /^0x[0-9a-f]{40}$/.test(r.data.packet.address) &&
  /#p=[0-9a-f]{16}\.[0-9a-f]{32}$/.test(r.data.shareLink), JSON.stringify(r.data.packet));
const pkt = r.data.packet, secret = r.data.shareLink.split("#p=")[1].split(".")[1];
check("password/secret not in response packet", !JSON.stringify(pkt).includes("moon123") && !JSON.stringify(pkt).includes(secret));

r = await call("POST", "/api/rp/verify", { id: pkt.id });
check("verify finds 100 USDT, active via relayer gas top-up", r.data.packet.status === "active" &&
  r.data.packet.total === "100" && r.data.packet.share === "25", JSON.stringify(r.data));

const recip = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
r = await call("POST", "/api/rp/claim", { id: pkt.id, secret: "0".repeat(32), recipient: recip, password: "moon123" });
check("claim wrong secret 403", r.status === 403);
r = await call("POST", "/api/rp/claim", { id: pkt.id, secret, recipient: recip, password: "wrong" });
check("claim wrong password 403", r.status === 403);
const before = sentTxs.length;
r = await call("POST", "/api/rp/claim", { id: pkt.id, secret, recipient: recip, password: "moon123" });
check("claim free 25 USDT + tx", r.status === 200 && r.data.amount === "25" && sentTxs.length >= before + 1, JSON.stringify(r.data));
r = await call("POST", "/api/rp/claim", { id: pkt.id, secret, recipient: recip, password: "moon123" });
check("duplicate recipient blocked", r.status === 400);
r = await call("GET", "/api/rp/my");
check("my packets + owner share link recovered", r.data.packets.length === 1 && r.data.packets[0].shareLink.includes(secret) && r.data.packets[0].claimed === 1);
r = await call("POST", "/api/rp/refund", { id: pkt.id, to: recip });
check("refund blocked while active", r.status === 400);

// safe mode: no master secret
const env2 = { ...env, PACKET_MASTER_SECRET: "" };
const res2 = await handleRequest(new Request("https://www.tapescan.online/api/rp/config"), env2);
const cfg2 = await res2.json();
check("safe mode without master", cfg2.safeMode === true && cfg2.create === false);

console.log(`\n${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);
