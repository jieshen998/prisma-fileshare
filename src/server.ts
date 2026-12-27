// 私人云盘 — Prisma Compute 免费档
// 文件本体存在 Prisma 的 S3 桶存储里，文件名/大小等信息存在 Postgres 里。
// 纯私人使用：没有分享链接、没有公开预览页，所有页面和文件都必须登录后才能访问。
import { SQL } from "bun";
import service from "./service.ts";

const { db, store } = service.load();
const sql = new SQL({ url: db.url, max: 1, idleTimeout: 10, prepare: false });
const s3 = new Bun.S3Client({
  endpoint: store.url,
  bucket: store.bucket,
  accessKeyId: store.accessKeyId,
  secretAccessKey: store.secretAccessKey,
});

const MAX_FILE_SIZE = 1024 * 1024 * 1024; // 单个文件上限 1GB（流式传输，不占内存）

// 表结构与旧版文件分享站完全一致，旧文件直接能在新界面看到，不丢数据。
await sql`
  CREATE TABLE IF NOT EXISTS file_meta (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    mime TEXT NOT NULL DEFAULT 'application/octet-stream',
    size BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )
`;
// 旧版的单文件分享密码列：保留列本身兼容旧表结构，私人云盘不再使用它，
// 旧文件即使设过分享密码，登录后也能直接查看/下载。
await sql`ALTER TABLE file_meta ADD COLUMN IF NOT EXISTS password TEXT`;
await sql`CREATE TABLE IF NOT EXISTS site_config (key TEXT PRIMARY KEY, value TEXT)`;

function hashPassword(pw: string): string {
  return new Bun.CryptoHasher("sha256").update(pw).digest("hex");
}

// 网站登录密码：存在数据库里（site_config.admin_password，存哈希）。
// 私人云盘强制要求设密码：没设密码时只开放「设置密码」页，上传/查看全部关闭。
let adminPwHash: string | null = null;
async function loadAdminPw() {
  const rows = (await sql`SELECT value FROM site_config WHERE key = 'admin_password'`) as { value: string }[];
  adminPwHash = rows.length ? rows[0]!.value : null;
}
await loadAdminPw();

// 登录通行证 cookie：与旧版同名同算法，部署新版后已登录的设备不用重新登录。
function adminToken(): string {
  return new Bun.CryptoHasher("sha256").update(`admin:${adminPwHash}`).digest("hex");
}
function isAuthed(req: Request): boolean {
  if (!adminPwHash) return false;
  const cookie = req.headers.get("cookie") ?? "";
  const token = cookie.match(/fs_admin=([a-f0-9]+)/)?.[1];
  return token === adminToken();
}
function sessionCookie(req: Request): string {
  const https = new URL(req.url).protocol === "https:" || req.headers.get("x-forwarded-proto") === "https";
  return `fs_admin=${adminToken()}; HttpOnly; Path=/; Max-Age=${30 * 24 * 3600}; SameSite=Lax${https ? "; Secure" : ""}`;
}

// 登录失败限速：同一 IP 连续错 10 次锁 10 分钟，防止有人暴力猜密码
const loginFails = new Map<string, { count: number; until: number }>();
function clientIp(req: Request): string {
  return (req.headers.get("x-forwarded-for") ?? "").split(",")[0]!.trim() || "unknown";
}

const SEC_HEADERS: Record<string, string> = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "content-security-policy":
    "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; media-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'",
};

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

function fmtSize(n: number): string {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + " MB";
  return (n / 1024 / 1024 / 1024).toFixed(2) + " GB";
}

function newId(): string {
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  let id = "";
  const buf = new Uint8Array(10);
  crypto.getRandomValues(buf);
  for (const b of buf) id += chars[b % chars.length];
  return id;
}

const ID_RE = /^[a-z0-9]{1,64}$/;

type FileRow = { id: string; name: string; mime: string; size: number; created_at: string };

async function listFiles(): Promise<FileRow[]> {
  return (await sql`
    SELECT id, name, mime, size, created_at FROM file_meta ORDER BY created_at DESC
  `) as FileRow[];
}

// ---------- 登录 / 首次设置密码页 ----------
function renderAuthPage(mode: "login" | "setup", error = ""): Response {
  const isSetup = mode === "setup";
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${isSetup ? "设置密码" : "登录"} · 我的云盘</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    min-height: 100vh; min-height: 100dvh;
    font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
    color: #1e293b;
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    padding: 22px 18px;
    background:
      radial-gradient(560px 380px at 12% 8%, rgba(56, 189, 248, .38), transparent 62%),
      radial-gradient(640px 440px at 88% 88%, rgba(167, 139, 250, .34), transparent 62%),
      radial-gradient(480px 320px at 82% 12%, rgba(45, 212, 191, .26), transparent 60%),
      linear-gradient(150deg, #dbeafe 0%, #e0e7ff 46%, #f3e8ff 100%);
  }
  .card {
    width: min(400px, 100%);
    background: rgba(255, 255, 255, .88);
    backdrop-filter: blur(18px) saturate(1.4);
    -webkit-backdrop-filter: blur(18px) saturate(1.4);
    border: 1px solid rgba(255, 255, 255, .75);
    border-radius: 24px;
    padding: 40px 34px 30px;
    box-shadow: 0 24px 60px rgba(37, 64, 175, .18), 0 4px 16px rgba(37, 64, 175, .08);
    text-align: center;
  }
  @media (max-width: 480px) { .card { padding: 34px 24px 26px; border-radius: 22px; } }
  .brand {
    width: 68px; height: 68px; margin: 0 auto 16px;
    border-radius: 20px;
    background: linear-gradient(140deg, #38bdf8 0%, #2563eb 55%, #7c3aed 115%);
    box-shadow: 0 12px 26px rgba(37, 99, 235, .38), inset 0 1px 0 rgba(255,255,255,.45);
    display: flex; align-items: center; justify-content: center;
  }
  .brand svg { width: 38px; height: 38px; }
  h1 { font-size: 23px; font-weight: 700; letter-spacing: .5px; color: #0f172a; margin-bottom: 8px; }
  .sub { color: #64748b; font-size: 13.5px; line-height: 1.75; margin-bottom: 26px; }
  .field { position: relative; margin-bottom: 14px; }
  .field .ico {
    position: absolute; left: 15px; top: 50%; transform: translateY(-50%);
    font-size: 15px; opacity: .45; pointer-events: none;
  }
  input {
    width: 100%; border: 1.5px solid #e2e8f0; background: rgba(248, 250, 252, .9);
    border-radius: 14px; padding: 14px 16px 14px 42px; font-size: 15px; outline: none;
    transition: border-color .18s, box-shadow .18s, background .18s; color: #0f172a;
  }
  input::placeholder { color: #94a3b8; }
  input:focus { border-color: #3b82f6; background: #fff; box-shadow: 0 0 0 4px rgba(59, 130, 246, .15); }
  button {
    width: 100%; border: 0; border-radius: 14px; padding: 14px; margin-top: 4px;
    font-size: 15.5px; font-weight: 600; letter-spacing: 2px; color: #fff; cursor: pointer;
    background: linear-gradient(135deg, #3b82f6, #2563eb 55%, #6d28d9 130%);
    box-shadow: 0 10px 24px rgba(37, 99, 235, .35);
    transition: transform .12s, box-shadow .18s, filter .18s;
  }
  button:hover { filter: brightness(1.06); box-shadow: 0 12px 28px rgba(37, 99, 235, .42); }
  button:active { transform: translateY(1px) scale(.995); }
  .err { color: #dc2626; font-size: 13px; min-height: 20px; margin-top: 14px; }
  .foot { margin-top: 22px; color: rgba(51, 65, 85, .55); font-size: 12px; letter-spacing: 1px; text-align: center; }
</style>
</head>
<body>
<div class="card">
  <div class="brand"><svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.5 19a4.5 4.5 0 0 0 .42-8.98 6 6 0 0 0-11.7 1.62A4 4 0 0 0 7 19h10.5z" fill="rgba(255,255,255,.18)"/><path d="M12 12v6"/><path d="m9.5 14.5 2.5-2.5 2.5 2.5"/></svg></div>
  <h1>${isSetup ? "先设置云盘密码" : "我的云盘"}</h1>
  <div class="sub">${isSetup ? "这是你的私人云盘。先设一个登录密码，设好之前上传和查看功能都不开放，别人打开这个网址也什么都看不到。" : "私人云盘，登录后才能查看文件<br>随手备份 · 随处查看"}</div>
  <form method="post" action="${isSetup ? "/setup" : "/login"}">
    <div class="field"><span class="ico">🔒</span><input type="password" name="password" placeholder="${isSetup ? "设置密码（至少 6 位）" : "请输入登录密码"}" autocomplete="${isSetup ? "new-password" : "current-password"}" autofocus required></div>
    ${isSetup ? `<div class="field"><span class="ico">🔑</span><input type="password" name="confirm" placeholder="再输入一次确认" autocomplete="new-password" required></div>` : ""}
    <button type="submit">${isSetup ? "设置并进入云盘" : "登 录"}</button>
  </form>
  <div class="err">${esc(error)}</div>
</div>
<div class="foot">私人云盘 · 仅本人登录可见</div>
</body>
</html>`;
  return new Response(html, {
    headers: { ...SEC_HEADERS, "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  });
}

async function handleSetup(req: Request): Promise<Response> {
  if (adminPwHash) return Response.redirect(new URL("/", req.url), 303); // 已设过密码，不再开放设置
  const form = await req.formData().catch(() => null);
  const pw = String(form?.get("password") ?? "");
  const confirm = String(form?.get("confirm") ?? "");
  if (pw.length < 6) return renderAuthPage("setup", "密码至少 6 位");
  if (pw !== confirm) return renderAuthPage("setup", "两次输入的密码不一致");
  adminPwHash = hashPassword(pw);
  await sql`INSERT INTO site_config (key, value) VALUES ('admin_password', ${adminPwHash}) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`;
  return new Response(null, { status: 303, headers: { location: "/", "set-cookie": sessionCookie(req) } });
}

async function handleLogin(req: Request): Promise<Response> {
  if (!adminPwHash) return Response.redirect(new URL("/", req.url), 303);
  const ip = clientIp(req);
  const rec = loginFails.get(ip);
  if (rec && rec.until > Date.now()) return renderAuthPage("login", "密码错太多次了，请 10 分钟后再试");
  const form = await req.formData().catch(() => null);
  const pw = String(form?.get("password") ?? "");
  if (hashPassword(pw) !== adminPwHash) {
    const count = (rec?.count ?? 0) + 1;
    loginFails.set(ip, { count, until: count >= 10 ? Date.now() + 10 * 60 * 1000 : 0 });
    return renderAuthPage("login", "密码不对，再试一次");
  }
  loginFails.delete(ip);
  return new Response(null, { status: 303, headers: { location: "/", "set-cookie": sessionCookie(req) } });
}

function handleLogout(): Response {
  return new Response(null, {
    status: 303,
    headers: { location: "/", "set-cookie": "fs_admin=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax" },
  });
}

// 修改登录密码（必须已登录 + 输对旧密码；私人云盘不允许取消密码）
async function handleChangePassword(req: Request): Promise<Response> {
  const form = await req.formData().catch(() => null);
  const oldPw = String(form?.get("old") ?? "");
  const newPw = String(form?.get("new") ?? "");
  if (hashPassword(oldPw) !== adminPwHash) return Response.redirect(new URL("/?pwerr=1", req.url), 303);
  if (newPw.length < 6) return Response.redirect(new URL("/?pwshort=1", req.url), 303);
  adminPwHash = hashPassword(newPw);
  await sql`INSERT INTO site_config (key, value) VALUES ('admin_password', ${adminPwHash}) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`;
  return new Response(null, { status: 303, headers: { location: "/?pwok=1", "set-cookie": sessionCookie(req) } });
}

// ---------- 云盘主页 ----------
async function renderHome(url: URL): Promise<Response> {
  const files = await listFiles();
  const data = files.map((f) => ({
    id: f.id,
    name: f.name,
    mime: f.mime,
    size: Number(f.size),
    created: new Date(f.created_at).getTime(),
  }));
  // 嵌入 JSON 时转义 </script> 等危险序列，文件名再怪也冲不破页面
  const dataJson = JSON.stringify(data).replace(/</g, "\\u003c");
  const banner = url.searchParams.has("pwok")
    ? "登录密码已修改"
    : url.searchParams.has("pwerr")
      ? "当前密码不对，密码没改成"
      : url.searchParams.has("pwshort")
        ? "新密码至少 6 位，密码没改成"
        : "";
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>我的云盘</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
    color: #1e293b; min-height: 100vh;
    background:
      radial-gradient(700px 340px at 8% -60px, rgba(56, 189, 248, .20), transparent 62%),
      radial-gradient(760px 380px at 96% -80px, rgba(167, 139, 250, .18), transparent 62%),
      linear-gradient(180deg, #eef4ff 0%, #f4f6fb 240px, #f4f6fb 100%);
  }
  .wrap { max-width: 960px; margin: 0 auto; padding: 20px 14px 60px; }
  header { display: flex; align-items: center; gap: 12px; margin-bottom: 16px; }
  header .brand {
    width: 44px; height: 44px; border-radius: 13px; flex-shrink: 0;
    background: linear-gradient(140deg, #38bdf8 0%, #2563eb 55%, #7c3aed 115%);
    box-shadow: 0 8px 18px rgba(37, 99, 235, .32), inset 0 1px 0 rgba(255,255,255,.45);
    display: flex; align-items: center; justify-content: center;
  }
  header .brand svg { width: 25px; height: 25px; }
  header h1 { font-size: 21px; font-weight: 700; color: #0f172a; letter-spacing: .5px; }
  header .tagline { font-size: 12px; color: #94a3b8; margin-top: 1px; }
  header .spacer { flex: 1; }
  .ghost {
    border: 1px solid rgba(203, 213, 225, .9); background: rgba(255,255,255,.85);
    border-radius: 999px; padding: 8px 16px; font-size: 13px; cursor: pointer; color: #475569;
    transition: all .15s;
  }
  .ghost:hover { border-color: #93c5fd; color: #2563eb; }
  .stats {
    position: relative; overflow: hidden;
    background: linear-gradient(128deg, #0ea5e9 0%, #2563eb 52%, #7c3aed 125%);
    color: #fff; border-radius: 20px; padding: 22px 24px; margin-bottom: 14px;
    display: flex; gap: 34px; flex-wrap: wrap;
    box-shadow: 0 16px 36px rgba(37, 99, 235, .30);
  }
  .stats::before, .stats::after {
    content: ""; position: absolute; border-radius: 50%;
    background: rgba(255,255,255,.14); pointer-events: none;
  }
  .stats::before { width: 220px; height: 220px; right: -70px; top: -110px; }
  .stats::after { width: 130px; height: 130px; right: 90px; bottom: -90px; background: rgba(255,255,255,.10); }
  .stats > div { position: relative; z-index: 1; }
  .stats .num { font-size: 26px; font-weight: 700; letter-spacing: .3px; }
  .stats .lab { font-size: 12px; opacity: .85; margin-top: 3px; letter-spacing: 1px; }
  #banner { display: ${banner ? "block" : "none"}; background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; border-radius: 14px; padding: 11px 16px; font-size: 13.5px; margin-bottom: 14px; }
  #drop {
    border: 2px dashed #93c5fd; border-radius: 20px; padding: 30px 18px; text-align: center;
    cursor: pointer; margin-bottom: 14px; transition: all .18s;
    background: linear-gradient(160deg, rgba(219,234,254,.75), rgba(237,233,254,.65));
  }
  #drop:hover, #drop.over { border-color: #2563eb; background: linear-gradient(160deg, #dbeafe, #ede9fe); box-shadow: 0 10px 26px rgba(37,99,235,.14); }
  #drop .big { font-size: 16px; font-weight: 600; color: #1d4ed8; margin-bottom: 5px; }
  #drop .small { font-size: 12.5px; color: #7c8da6; }
  #uploads { display: none; background: #fff; border-radius: 16px; padding: 16px 18px; margin-bottom: 14px; box-shadow: 0 4px 18px rgba(15,40,80,.06); }
  .up-row { margin-bottom: 11px; font-size: 13px; }
  .up-row:last-child { margin-bottom: 0; }
  .up-top { display: flex; justify-content: space-between; gap: 10px; margin-bottom: 6px; }
  .up-name { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .up-pct { color: #2563eb; flex-shrink: 0; font-weight: 600; }
  .up-bar { height: 8px; background: #e8eef7; border-radius: 99px; overflow: hidden; }
  .up-fill { height: 100%; width: 0%; border-radius: 99px; background: linear-gradient(90deg, #38bdf8, #2563eb); transition: width .2s; }
  .up-row.err .up-pct { color: #dc2626; }
  .up-row.err .up-fill { background: #dc2626; }
  .toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 6px; }
  .tab {
    border: 1px solid rgba(203,213,225,.9); background: rgba(255,255,255,.9);
    border-radius: 999px; padding: 8px 18px; font-size: 13.5px; cursor: pointer; color: #475569;
    transition: all .15s;
  }
  .tab:hover { border-color: #93c5fd; color: #2563eb; }
  .tab.on {
    background: linear-gradient(135deg, #3b82f6, #2563eb); border-color: transparent; color: #fff;
    font-weight: 600; box-shadow: 0 6px 16px rgba(37,99,235,.32);
  }
  #search {
    flex: 1; min-width: 140px; border: 1px solid rgba(203,213,225,.9); border-radius: 999px;
    padding: 9px 18px; font-size: 13.5px; outline: none; background: rgba(255,255,255,.9);
    transition: border-color .15s, box-shadow .15s;
  }
  #search:focus { border-color: #3b82f6; box-shadow: 0 0 0 4px rgba(59,130,246,.14); }
  .month { font-size: 15.5px; font-weight: 700; margin: 24px 2px 12px; color: #0f172a; }
  .month .cnt { font-size: 12px; color: #a8b6c8; font-weight: 400; margin-left: 7px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 13px; }
  @media (max-width: 560px) { .grid { grid-template-columns: repeat(3, 1fr); gap: 9px; } .stats { gap: 22px; padding: 19px 20px; } }
  .tile {
    background: #fff; border-radius: 16px; overflow: hidden;
    box-shadow: 0 3px 14px rgba(15,40,80,.06); transition: transform .16s, box-shadow .16s;
  }
  .tile:hover { transform: translateY(-2px); box-shadow: 0 10px 26px rgba(15,40,80,.12); }
  .thumb { position: relative; aspect-ratio: 1; background: #e8eef7; cursor: pointer; overflow: hidden; }
  .thumb img, .thumb video { width: 100%; height: 100%; object-fit: cover; display: block; }
  .thumb .play {
    position: absolute; inset: 0; display: flex; align-items: center; justify-content: center;
    color: #fff; font-size: 30px; pointer-events: none;
    background: radial-gradient(46px 46px at 50% 50%, rgba(15,23,42,.42), transparent 72%);
    text-shadow: 0 2px 10px rgba(0,0,0,.5);
  }
  .thumb .noimg { width: 100%; height: 100%; display: flex; align-items: center; justify-content: center; font-size: 34px; background: linear-gradient(150deg, #eef4ff, #f1eafd); }
  .tile-meta { padding: 9px 11px 11px; }
  .tile-name { font-size: 12.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: #334155; }
  .tile-sub { font-size: 11.5px; color: #a8b6c8; margin: 3px 0 8px; }
  .tile-btns { display: flex; gap: 6px; }
  .mini {
    flex: 1; border: 1px solid #e6edf6; background: #f6f9fd; border-radius: 9px; padding: 6px 0;
    font-size: 12px; cursor: pointer; color: #475569; text-align: center; text-decoration: none;
    transition: all .14s;
  }
  .mini:hover { border-color: #93c5fd; color: #2563eb; background: #eff6ff; }
  .mini.del { color: #e05252; }
  .mini.del:hover { border-color: #fca5a5; color: #dc2626; background: #fef2f2; }
  .rows { display: flex; flex-direction: column; gap: 9px; margin-top: 13px; }
  .row {
    display: flex; align-items: center; gap: 13px; background: #fff; border-radius: 16px;
    padding: 13px 16px; box-shadow: 0 3px 14px rgba(15,40,80,.06);
  }
  .row .ico {
    font-size: 23px; flex-shrink: 0; width: 46px; height: 46px; border-radius: 13px;
    background: linear-gradient(150deg, #eef4ff, #f1eafd);
    display: flex; align-items: center; justify-content: center;
  }
  .row .meta { flex: 1; min-width: 0; }
  .row .name { font-size: 14px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: #1e293b; }
  .row .sub { font-size: 12px; color: #a8b6c8; margin-top: 3px; }
  .row .mini { flex: none; padding: 7px 16px; border-radius: 999px; }
  .empty { text-align: center; color: #a8b6c8; padding: 52px 0; font-size: 14px; line-height: 2; }
  .empty .big { font-size: 44px; }
  details.settings { margin-top: 36px; background: rgba(255,255,255,.92); border-radius: 16px; padding: 16px 20px; box-shadow: 0 3px 14px rgba(15,40,80,.06); }
  details.settings summary { cursor: pointer; font-size: 14px; font-weight: 600; color: #334155; }
  .pwform { display: flex; gap: 9px; flex-wrap: wrap; margin-top: 15px; }
  .pwform input {
    flex: 1; min-width: 140px; border: 1.5px solid #e2e8f0; border-radius: 12px;
    padding: 10px 14px; font-size: 13.5px; outline: none; background: #f8fafc;
    transition: border-color .15s, box-shadow .15s;
  }
  .pwform input:focus { border-color: #3b82f6; background: #fff; box-shadow: 0 0 0 4px rgba(59,130,246,.14); }
  .pwform button {
    background: linear-gradient(135deg, #3b82f6, #2563eb); color: #fff; border: 0; border-radius: 12px;
    padding: 10px 20px; font-size: 13.5px; font-weight: 600; cursor: pointer;
    box-shadow: 0 7px 18px rgba(37,99,235,.30);
  }
  footer { text-align: center; color: #b9c6d8; font-size: 12px; margin-top: 28px; line-height: 1.9; }
  #toast {
    position: fixed; left: 50%; bottom: 30px; transform: translateX(-50%) translateY(16px);
    background: rgba(15,23,42,.92); color: #fff; padding: 11px 20px; border-radius: 999px;
    font-size: 13.5px; opacity: 0; pointer-events: none; transition: all .25s;
    max-width: 90vw; text-align: center; z-index: 80; box-shadow: 0 12px 30px rgba(15,23,42,.35);
  }
  #toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }
  #viewer { position: fixed; inset: 0; background: rgba(5,10,20,.96); z-index: 70; display: none; flex-direction: column; }
  #viewer.open { display: flex; }
  .v-bar { display: flex; align-items: center; gap: 8px; padding: 13px 14px; color: #fff; }
  .v-name { flex: 1; min-width: 0; font-size: 13.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: rgba(255,255,255,.92); }
  .v-btn {
    background: rgba(255,255,255,.13); color: #fff; border: 0; border-radius: 999px;
    padding: 8px 16px; font-size: 13px; cursor: pointer; text-decoration: none; flex-shrink: 0;
    transition: background .15s;
  }
  .v-btn:hover { background: rgba(255,255,255,.24); }
  .v-btn.del { color: #fca5a5; }
  .v-stage { flex: 1; position: relative; display: flex; align-items: center; justify-content: center; overflow: hidden; }
  .v-stage img { max-width: 100%; max-height: 100%; object-fit: contain; }
  .v-stage video { width: 100%; max-height: 100%; background: #000; }
  .v-stage audio { width: min(480px, 90%); }
  .v-stage iframe { width: 100%; height: 100%; border: 0; background: #fff; }
  .v-nav {
    position: absolute; top: 50%; transform: translateY(-50%); width: 44px; height: 68px; border: 0;
    border-radius: 14px; background: rgba(255,255,255,.13); color: #fff; font-size: 26px; cursor: pointer; z-index: 2;
    transition: background .15s;
  }
  .v-nav:hover { background: rgba(255,255,255,.26); }
  .v-prev { left: 10px; } .v-next { right: 10px; }
  .v-nav:disabled { opacity: .22; }
  .v-count { text-align: center; color: rgba(255,255,255,.6); font-size: 12.5px; padding: 11px; letter-spacing: 1px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <span class="brand"><svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.5 19a4.5 4.5 0 0 0 .42-8.98 6 6 0 0 0-11.7 1.62A4 4 0 0 0 7 19h10.5z" fill="rgba(255,255,255,.18)"/><path d="M12 12v6"/><path d="m9.5 14.5 2.5-2.5 2.5 2.5"/></svg></span><div><h1>我的云盘</h1><div class="tagline">私人云盘 · 随手备份，随处查看</div></div>
    <span class="spacer"></span>
    <form method="post" action="/logout"><button class="ghost" type="submit">退出登录</button></form>
  </header>
  <div id="banner">${esc(banner)}</div>
  <div class="stats">
    <div><div class="num" id="st-size">-</div><div class="lab">已用空间</div></div>
    <div><div class="num" id="st-count">-</div><div class="lab">文件总数</div></div>
    <div><div class="num" id="st-media">-</div><div class="lab">图片 / 视频</div></div>
  </div>
  <div id="drop">
    <div class="big">⬆️ 点击选择，或把文件拖到这里</div>
    <div class="small">可一次多选照片、视频、文件 · 单个上限 1GB（建议 100MB 以内更快更稳）</div>
    <input id="file" type="file" multiple style="display:none">
  </div>
  <div id="uploads"></div>
  <div class="toolbar">
    <button class="tab on" data-f="all">全部</button>
    <button class="tab" data-f="image">图片</button>
    <button class="tab" data-f="video">视频</button>
    <button class="tab" data-f="file">文件</button>
    <input id="search" type="search" placeholder="搜索文件名…">
  </div>
  <div id="list"></div>
  <details class="settings">
    <summary>⚙️ 设置</summary>
    <form class="pwform" method="post" action="/change-password">
      <input type="password" name="old" placeholder="当前密码" autocomplete="current-password" required>
      <input type="password" name="new" placeholder="新密码（至少 6 位）" autocomplete="new-password" required>
      <button type="submit">修改登录密码</button>
    </form>
  </details>
  <footer>私人云盘 · 只有登录后才能查看，没有分享链接<br>免费档每月下载流量约 10GB，超了当月暂停、下月恢复</footer>
</div>
<div id="toast"></div>
<div id="viewer">
  <div class="v-bar">
    <div class="v-name" id="v-name"></div>
    <a class="v-btn" id="v-dl" href="#">下载</a>
    <button class="v-btn del" id="v-del">删除</button>
    <button class="v-btn" id="v-close">✕ 关闭</button>
  </div>
  <div class="v-stage" id="v-stage">
    <button class="v-nav v-prev" id="v-prev">‹</button>
    <div id="v-media" style="display:contents"></div>
    <button class="v-nav v-next" id="v-next">›</button>
  </div>
  <div class="v-count" id="v-count"></div>
</div>
<script>
var FILES = ${dataJson};
var filter = 'all';
var keyword = '';
var viewList = [];
var viewIdx = -1;

function kind(f) {
  var ext = (f.name.split('.').pop() || '').toLowerCase();
  if (f.mime.indexOf('image/') === 0 || ['png','jpg','jpeg','gif','webp','svg','bmp','ico','heic','heif','avif'].indexOf(ext) >= 0) return 'image';
  if (f.mime.indexOf('video/') === 0 || ['mp4','mov','mkv','webm','avi','m4v'].indexOf(ext) >= 0) return 'video';
  if (f.mime.indexOf('audio/') === 0 || ['mp3','wav','flac','ogg','m4a','aac'].indexOf(ext) >= 0) return 'audio';
  if (ext === 'pdf' || f.mime === 'application/pdf') return 'pdf';
  return 'file';
}
function icon(f) {
  var ext = (f.name.split('.').pop() || '').toLowerCase();
  var k = kind(f);
  if (k === 'audio') return '🎵';
  if (k === 'pdf') return '📕';
  if (['zip','rar','7z','tar','gz'].indexOf(ext) >= 0) return '🗜️';
  if (['doc','docx','txt','md'].indexOf(ext) >= 0) return '📄';
  if (['xls','xlsx','csv'].indexOf(ext) >= 0) return '📊';
  if (['ppt','pptx'].indexOf(ext) >= 0) return '📽️';
  if (['exe','msi','dmg','apk'].indexOf(ext) >= 0) return '📦';
  return '📁';
}
function fmtSize(n) {
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
  return (n / 1073741824).toFixed(2) + ' GB';
}
function fmtDate(t) {
  var d = new Date(t);
  return d.getFullYear() + '-' + (d.getMonth() + 1) + '-' + d.getDate();
}
function esc(s) {
  return s.replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; });
}
var toastTimer;
function toast(text) {
  var el = document.getElementById('toast');
  el.textContent = text;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function () { el.classList.remove('show'); }, 2600);
}

function renderStats() {
  var total = 0, imgs = 0, vids = 0;
  FILES.forEach(function (f) {
    total += f.size;
    var k = kind(f);
    if (k === 'image') imgs++;
    if (k === 'video') vids++;
  });
  document.getElementById('st-size').textContent = fmtSize(total);
  document.getElementById('st-count').textContent = FILES.length;
  document.getElementById('st-media').textContent = imgs + ' / ' + vids;
}

function tileHtml(f) {
  var k = kind(f);
  var thumb;
  if (k === 'image') {
    thumb = '<img loading="lazy" src="/view/' + f.id + '" alt="" onerror="this.outerHTML=\\'<div class=noimg>🖼️</div>\\'">';
  } else {
    thumb = '<video preload="metadata" muted playsinline src="/view/' + f.id + '#t=0.1"></video><div class="play">▶</div>';
  }
  return '<div class="tile"><div class="thumb" data-open="' + f.id + '">' + thumb + '</div>' +
    '<div class="tile-meta"><div class="tile-name" title="' + esc(f.name) + '">' + esc(f.name) + '</div>' +
    '<div class="tile-sub">' + fmtSize(f.size) + ' · ' + fmtDate(f.created) + '</div>' +
    '<div class="tile-btns"><a class="mini" href="/download/' + f.id + '">下载</a>' +
    '<button class="mini del" data-del="' + f.id + '">删除</button></div></div></div>';
}
function rowHtml(f) {
  var k = kind(f);
  var openable = (k === 'audio' || k === 'pdf');
  return '<div class="row"><div class="ico">' + icon(f) + '</div>' +
    '<div class="meta"><div class="name" title="' + esc(f.name) + '">' + esc(f.name) + '</div>' +
    '<div class="sub">' + fmtSize(f.size) + ' · ' + fmtDate(f.created) + '</div></div>' +
    (openable ? '<button class="mini" data-open="' + f.id + '">打开</button>' : '') +
    '<a class="mini" href="/download/' + f.id + '">下载</a>' +
    '<button class="mini del" data-del="' + f.id + '">删除</button></div>';
}

function render() {
  renderStats();
  var list = FILES.filter(function (f) {
    var k = kind(f);
    if (filter === 'image' && k !== 'image') return false;
    if (filter === 'video' && k !== 'video') return false;
    if (filter === 'file' && (k === 'image' || k === 'video')) return false;
    if (keyword && f.name.toLowerCase().indexOf(keyword) < 0) return false;
    return true;
  });
  var box = document.getElementById('list');
  if (!list.length) {
    box.innerHTML = '<div class="empty"><div class="big">☁️</div>' +
      (FILES.length ? '没有符合条件的文件' : '云盘还是空的，上传第一批照片试试') + '</div>';
    return;
  }
  // 按月份分组（FILES 已按时间倒序）
  var groups = [];
  var cur = null;
  list.forEach(function (f) {
    var d = new Date(f.created);
    var key = d.getFullYear() + '年' + (d.getMonth() + 1) + '月';
    if (!cur || cur.key !== key) { cur = { key: key, items: [] }; groups.push(cur); }
    cur.items.push(f);
  });
  var html = '';
  groups.forEach(function (g) {
    html += '<div class="month">' + g.key + '<span class="cnt">' + g.items.length + ' 个</span></div>';
    var media = g.items.filter(function (f) { var k = kind(f); return k === 'image' || k === 'video'; });
    var others = g.items.filter(function (f) { var k = kind(f); return k !== 'image' && k !== 'video'; });
    if (media.length) html += '<div class="grid">' + media.map(tileHtml).join('') + '</div>';
    if (others.length) html += '<div class="rows">' + others.map(rowHtml).join('') + '</div>';
  });
  box.innerHTML = html;
}

document.querySelectorAll('.tab').forEach(function (t) {
  t.addEventListener('click', function () {
    document.querySelectorAll('.tab').forEach(function (x) { x.classList.remove('on'); });
    t.classList.add('on');
    filter = t.dataset.f;
    render();
  });
});
document.getElementById('search').addEventListener('input', function (e) {
  keyword = e.target.value.trim().toLowerCase();
  render();
});

// ---------- 查看器（大图 / 视频 / 音频 / PDF，可左右切换） ----------
function openViewer(id) {
  // 切换范围 = 当前筛选下所有可打开的文件（图片/视频/音频/PDF），按显示顺序
  viewList = FILES.filter(function (f) {
    var k = kind(f);
    if (k === 'file') return false;
    if (filter === 'image' && k !== 'image') return false;
    if (filter === 'video' && k !== 'video') return false;
    if (filter === 'file') return false;
    if (keyword && f.name.toLowerCase().indexOf(keyword) < 0) return false;
    return true;
  });
  viewIdx = viewList.findIndex(function (f) { return f.id === id; });
  if (viewIdx < 0) { viewList = FILES.filter(function (f) { return f.id === id; }); viewIdx = 0; }
  document.getElementById('viewer').classList.add('open');
  showCurrent();
}
function showCurrent() {
  var f = viewList[viewIdx];
  if (!f) return closeViewer();
  var k = kind(f);
  var url = '/view/' + f.id;
  var media = document.getElementById('v-media');
  if (k === 'image') media.innerHTML = '<img src="' + url + '" alt="">';
  else if (k === 'video') media.innerHTML = '<video src="' + url + '" controls playsinline autoplay></video>';
  else if (k === 'audio') media.innerHTML = '<audio src="' + url + '" controls autoplay></audio>';
  else media.innerHTML = '<iframe src="' + url + '"></iframe>';
  document.getElementById('v-name').textContent = f.name + ' · ' + fmtSize(f.size);
  document.getElementById('v-dl').href = '/download/' + f.id;
  document.getElementById('v-count').textContent = (viewIdx + 1) + ' / ' + viewList.length;
  document.getElementById('v-prev').disabled = viewIdx <= 0;
  document.getElementById('v-next').disabled = viewIdx >= viewList.length - 1;
}
function step(d) {
  var n = viewIdx + d;
  if (n < 0 || n >= viewList.length) return;
  viewIdx = n;
  showCurrent();
}
function closeViewer() {
  document.getElementById('viewer').classList.remove('open');
  document.getElementById('v-media').innerHTML = '';
}
document.getElementById('v-prev').addEventListener('click', function () { step(-1); });
document.getElementById('v-next').addEventListener('click', function () { step(1); });
document.getElementById('v-close').addEventListener('click', closeViewer);
document.getElementById('v-del').addEventListener('click', function () {
  var f = viewList[viewIdx];
  if (f) deleteFile(f, true);
});
document.addEventListener('keydown', function (e) {
  if (!document.getElementById('viewer').classList.contains('open')) return;
  if (e.key === 'Escape') closeViewer();
  if (e.key === 'ArrowLeft') step(-1);
  if (e.key === 'ArrowRight') step(1);
});
var touchX = null;
document.getElementById('v-stage').addEventListener('touchstart', function (e) { touchX = e.touches[0].clientX; }, { passive: true });
document.getElementById('v-stage').addEventListener('touchend', function (e) {
  if (touchX === null) return;
  var dx = e.changedTouches[0].clientX - touchX;
  touchX = null;
  if (Math.abs(dx) > 60) step(dx < 0 ? 1 : -1);
}, { passive: true });

// ---------- 删除（二次确认） ----------
async function deleteFile(f, inViewer) {
  if (!confirm('删除「' + f.name + '」？删了就找不回来了。')) return;
  try {
    var r = await fetch('/delete/' + f.id, { method: 'POST' });
    if (!r.ok) throw new Error('del');
    FILES = FILES.filter(function (x) { return x.id !== f.id; });
    toast('已删除');
    if (inViewer) {
      viewList = viewList.filter(function (x) { return x.id !== f.id; });
      if (!viewList.length) closeViewer();
      else { if (viewIdx >= viewList.length) viewIdx = viewList.length - 1; showCurrent(); }
    }
    render();
  } catch (e) { toast('删除失败，稍后再试'); }
}
document.getElementById('list').addEventListener('click', function (e) {
  var open = e.target.closest('[data-open]');
  if (open) { openViewer(open.dataset.open); return; }
  var del = e.target.closest('[data-del]');
  if (del) {
    var f = FILES.find(function (x) { return x.id === del.dataset.del; });
    if (f) deleteFile(f, false);
  }
});

// ---------- 批量上传（逐个传，各自显示进度） ----------
var drop = document.getElementById('drop');
var input = document.getElementById('file');
var queue = [];
var uploading = false;
drop.addEventListener('click', function () { input.click(); });
drop.addEventListener('dragover', function (e) { e.preventDefault(); drop.classList.add('over'); });
drop.addEventListener('dragleave', function () { drop.classList.remove('over'); });
drop.addEventListener('drop', function (e) {
  e.preventDefault();
  drop.classList.remove('over');
  enqueue(e.dataTransfer.files);
});
input.addEventListener('change', function () { enqueue(input.files); input.value = ''; });

function enqueue(fileList) {
  var box = document.getElementById('uploads');
  Array.prototype.forEach.call(fileList, function (file) {
    var row = document.createElement('div');
    row.className = 'up-row';
    row.innerHTML = '<div class="up-top"><span class="up-name"></span><span class="up-pct">等待中</span></div><div class="up-bar"><div class="up-fill"></div></div>';
    row.querySelector('.up-name').textContent = file.name + '（' + fmtSize(file.size) + '）';
    box.appendChild(row);
    queue.push({ file: file, row: row });
  });
  if (queue.length) box.style.display = 'block';
  pump();
}
async function pump() {
  if (uploading) return;
  uploading = true;
  var done = 0, failed = 0;
  while (queue.length) {
    var job = queue.shift();
    var ok = await uploadOne(job.file, job.row);
    if (ok) done++; else failed++;
  }
  uploading = false;
  if (done) {
    toast('上传完成 ' + done + ' 个' + (failed ? '，失败 ' + failed + ' 个' : ''));
    setTimeout(function () { location.reload(); }, 700);
  } else if (failed) {
    toast('上传失败，请检查网络后重试');
  }
}
function setPct(row, pct, text) {
  row.querySelector('.up-fill').style.width = pct + '%';
  row.querySelector('.up-pct').textContent = text;
}
async function uploadOne(file, row) {
  if (file.size > 1073741824) {
    row.classList.add('err');
    setPct(row, 100, '超过 1GB 上限');
    return false;
  }
  setPct(row, 0, '0%');
  try {
    // 直传桶：先向服务器要临时通行证，再把文件直接传进桶，绕开平台 60 秒限制
    var r = await fetch('/upload-url', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: file.name, type: file.type, size: file.size })
    });
    if (!r.ok) throw new Error('url');
    var j = await r.json();
    await putDirect(j.url, file, row);
    var c = await fetch('/complete', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: j.id, name: file.name, type: file.type, size: file.size })
    });
    if (!c.ok) throw new Error('complete');
    setPct(row, 100, '✓ 完成');
    return true;
  } catch (e) {
    return uploadViaServer(file, row);
  }
}
function putDirect(url, file, row) {
  return new Promise(function (resolve, reject) {
    var xhr = new XMLHttpRequest();
    xhr.open('PUT', url);
    xhr.upload.onprogress = function (e) {
      if (e.lengthComputable) {
        var p = Math.round(e.loaded / e.total * 100);
        setPct(row, p, p + '%');
      }
    };
    xhr.onload = function () { if (xhr.status >= 200 && xhr.status < 300) resolve(); else reject(new Error('put')); };
    xhr.onerror = function () { reject(new Error('put')); };
    xhr.send(file);
  });
}
function uploadViaServer(file, row) {
  return new Promise(function (resolve) {
    setPct(row, 0, '0%');
    var xhr = new XMLHttpRequest();
    xhr.open('POST', '/upload');
    xhr.setRequestHeader('x-file-name', encodeURIComponent(file.name));
    xhr.setRequestHeader('x-file-type', file.type || 'application/octet-stream');
    xhr.upload.onprogress = function (e) {
      if (e.lengthComputable) {
        var p = Math.round(e.loaded / e.total * 100);
        setPct(row, p, p + '%');
      }
    };
    xhr.onload = function () {
      if (xhr.status === 200) { setPct(row, 100, '✓ 完成'); resolve(true); }
      else {
        var msg = '上传失败';
        try { msg = JSON.parse(xhr.responseText).error || msg; } catch (e) {}
        row.classList.add('err');
        setPct(row, 100, msg);
        resolve(false);
      }
    };
    xhr.onerror = function () {
      row.classList.add('err');
      setPct(row, 100, '网络错误');
      resolve(false);
    };
    xhr.send(file);
  });
}

render();
</script>
</body>
</html>`;
  return new Response(html, {
    headers: { ...SEC_HEADERS, "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  });
}

// ---------- 上传 ----------
async function handleUpload(req: Request): Promise<Response> {
  // 前端把文件本身作为请求体发过来，文件名/类型放在请求头里。
  // 服务端流式转发到桶存储，不把整个文件读进内存；转发时数着字节，超上限就中断。
  const rawName = req.headers.get("x-file-name");
  if (!rawName || !req.body) return Response.json({ error: "没有收到文件" }, { status: 400 });
  const name = decodeURIComponent(rawName).slice(0, 255);
  const mime = req.headers.get("x-file-type") || "application/octet-stream";
  const declared = Number(req.headers.get("content-length") || 0);
  if (declared > MAX_FILE_SIZE) return Response.json({ error: "文件超过 1GB 上限" }, { status: 413 });
  const id = newId();
  let size = 0;
  let tooLarge = false;
  const counter = new TransformStream({
    transform(chunk, controller) {
      size += chunk.byteLength;
      if (size > MAX_FILE_SIZE) {
        tooLarge = true;
        throw new Error("too-large");
      }
      controller.enqueue(chunk);
    },
  });
  try {
    const putUrl = s3.presign(id, { method: "PUT", expiresIn: 3600 });
    const res = await fetch(putUrl, {
      method: "PUT",
      body: req.body.pipeThrough(counter),
      headers: declared > 0 ? { "content-length": String(declared) } : undefined,
      // @ts-ignore 流式请求体需要 duplex
      duplex: "half",
    });
    if (!res.ok) throw new Error("bucket PUT failed: " + res.status);
  } catch (e) {
    try { await s3.delete(id); } catch {}
    if (tooLarge) return Response.json({ error: "文件超过 1GB 上限" }, { status: 413 });
    throw e;
  }
  if (!(await s3.file(id).exists())) return Response.json({ error: "文件保存失败，请重试" }, { status: 500 });
  await sql`INSERT INTO file_meta (id, name, mime, size) VALUES (${id}, ${name}, ${mime}, ${size})`;
  return Response.json({ id });
}

// 直传桶：浏览器先向服务器要一张临时通行证（预签名链接），再把文件直接传进桶，
// 不经过服务器转发，绕开平台「60 秒内必须开始返回」的限制，大文件也能慢慢传完。
// 通行证只能登录后领取，且只对这一个新文件 id 有效、1 小时过期。
async function handleUploadUrl(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { name?: string; type?: string; size?: number };
  const name = (body.name ?? "").trim();
  const size = Number(body.size ?? 0);
  if (!name || !(size > 0)) return Response.json({ error: "缺少文件信息" }, { status: 400 });
  if (size > MAX_FILE_SIZE) return Response.json({ error: `文件太大了，单个文件上限 ${fmtSize(MAX_FILE_SIZE)}` }, { status: 413 });
  const id = newId();
  const url = s3.presign(id, { method: "PUT", expiresIn: 3600 });
  return Response.json({ id, url });
}

// 直传完成后浏览器回来登记：确认文件真的在桶里，再把信息写进数据库
async function handleComplete(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { id?: string; name?: string; type?: string; size?: number };
  const id = (body.id ?? "").trim();
  const name = (body.name ?? "").trim().slice(0, 255);
  if (!ID_RE.test(id) || !name) return Response.json({ error: "缺少文件信息" }, { status: 400 });
  const obj = s3.file(id);
  if (!(await obj.exists())) return Response.json({ error: "文件还没传完" }, { status: 400 });
  const size = obj.size > 0 ? obj.size : Number(body.size ?? 0);
  if (size > MAX_FILE_SIZE) {
    try { await s3.delete(id); } catch {}
    return Response.json({ error: "文件超过 1GB 上限" }, { status: 413 });
  }
  const rows = (await sql`
    INSERT INTO file_meta (id, name, mime, size) VALUES (${id}, ${name}, ${body.type || "application/octet-stream"}, ${size})
    ON CONFLICT (id) DO NOTHING RETURNING id
  `) as { id: string }[];
  if (rows.length === 0) return Response.json({ error: "文件已登记" }, { status: 409 });
  return Response.json({ id });
}

// ---------- 查看 / 下载（都必须登录，路由层已拦截） ----------
async function handleFile(id: string, req: Request, inline: boolean): Promise<Response> {
  if (!ID_RE.test(id)) return new Response("文件不存在", { status: 404 });
  const rows = (await sql`SELECT name, mime, size FROM file_meta WHERE id = ${id}`) as {
    name: string;
    mime: string;
    size: number;
  }[];
  if (rows.length === 0) return new Response("文件不存在", { status: 404 });
  const f = rows[0]!;
  const obj = s3.file(id);
  if (!(await obj.exists())) return new Response("文件不存在", { status: 404 });
  const total = Number(f.size);
  const disposition = `${inline ? "inline" : "attachment"}; filename*=UTF-8''${encodeURIComponent(f.name)}`;
  // 缩略图和大图会反复看：允许浏览器私有缓存（id 唯一、内容永不变），省下载流量
  const cache = inline ? "private, max-age=604800, immutable" : "private, no-store";
  // 视频要能拖进度条，浏览器会发 Range 请求，只返回请求的那一段
  const range = req.headers.get("range");
  const m = range?.match(/^bytes=(\d*)-(\d*)$/);
  if (m && total > 0) {
    let start = m[1] ? Number(m[1]) : 0;
    let end = m[2] ? Number(m[2]) : total - 1;
    if (m[1] === "" && m[2]) {
      start = Math.max(0, total - Number(m[2]));
      end = total - 1;
    }
    end = Math.min(end, total - 1);
    if (start > end || start >= total) {
      return new Response(null, { status: 416, headers: { "content-range": `bytes */${total}` } });
    }
    return new Response(obj.slice(start, end + 1).stream(), {
      status: 206,
      headers: {
        ...SEC_HEADERS,
        "content-type": f.mime,
        "content-length": String(end - start + 1),
        "content-range": `bytes ${start}-${end}/${total}`,
        "accept-ranges": "bytes",
        "content-disposition": disposition,
        "cache-control": cache,
      },
    });
  }
  return new Response(obj.stream(), {
    headers: {
      ...SEC_HEADERS,
      "content-type": f.mime,
      "content-length": String(total),
      "accept-ranges": "bytes",
      "content-disposition": disposition,
      "cache-control": cache,
    },
  });
}

async function handleDelete(id: string): Promise<Response> {
  if (!ID_RE.test(id)) return Response.json({ error: "文件不存在" }, { status: 404 });
  await sql`DELETE FROM file_meta WHERE id = ${id}`;
  await s3.delete(id);
  return Response.json({ ok: true });
}

// ---------- 路由：除登录/首次设密码外，全部要求登录 ----------
Bun.serve({
  port: service.port(),
  hostname: "0.0.0.0",
  // 免费档闲置后数据库会休眠，首次查询可能要等十几秒唤醒，放宽超时到 120 秒
  idleTimeout: 120,
  // Bun 默认只接受 128MB 以内的请求体，放宽到 1GB 上限
  maxRequestBodySize: MAX_FILE_SIZE + 1024 * 1024,
  async fetch(req) {
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      // 唯一不设防的入口：登录、退出、首次设置密码（设过之后 /setup 自动关闭）
      if (req.method === "POST" && path === "/login") return await handleLogin(req);
      if (req.method === "POST" && path === "/logout") return handleLogout();
      if (req.method === "POST" && path === "/setup") return await handleSetup(req);

      if (!isAuthed(req)) {
        // 未登录：页面类请求一律回登录/设置页，接口类请求返回 401
        if (req.method === "GET" || req.method === "HEAD") {
          if (path === "/") return renderAuthPage(adminPwHash ? "login" : "setup");
          return Response.redirect(new URL("/", req.url), 303);
        }
        return Response.json({ error: "需要先登录" }, { status: 401 });
      }

      if (req.method === "GET" && path === "/") return await renderHome(url);
      if (req.method === "POST" && path === "/change-password") return await handleChangePassword(req);
      if (req.method === "POST" && path === "/upload") return await handleUpload(req);
      if (req.method === "POST" && path === "/upload-url") return await handleUploadUrl(req);
      if (req.method === "POST" && path === "/complete") return await handleComplete(req);
      if ((req.method === "GET" || req.method === "HEAD") && path.startsWith("/view/"))
        return await handleFile(path.slice(6), req, true);
      if ((req.method === "GET" || req.method === "HEAD") && path.startsWith("/download/"))
        return await handleFile(path.slice(10), req, false);
      if (req.method === "POST" && path.startsWith("/delete/")) return await handleDelete(path.slice(8));
      // 旧版分享链接（/f/、/unlock/、/set-file-password/、/set-password）已全部移除，统一 404
      return new Response("Not Found", { status: 404 });
    } catch (e) {
      console.error(e);
      return new Response("服务器出错了，稍后再试", { status: 500 });
    }
  },
});

console.log("私人云盘已启动，端口 " + service.port());
