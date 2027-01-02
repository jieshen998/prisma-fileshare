// 私人云盘 — Prisma Compute 免费档
// 文件本体存在 Prisma 的 S3 桶存储里，文件名/大小等信息存在 Postgres 里。
// 纯私人使用：没有分享链接、没有公开预览页，所有页面和文件都必须登录后才能访问。
import { SQL } from "bun";
import { deflateRawSync, inflateRawSync } from "node:zlib";
import service from "./service.ts";
import {
  officeKind, isLegacyOffice, extractOffice, applyOfficeEdits, OFFICE_MAX_BYTES,
  type OfficeEdit,
} from "./office.ts";
import {
  sniffBytes, decodeText, extOf, needsSniff, kindFromNameMime, officeKindFromMime,
  type SniffResult,
} from "./sniff.ts";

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
// 收藏 / 回收站：兼容加列，旧文件默认未收藏、不在回收站，数据零迁移。
await sql`ALTER TABLE file_meta ADD COLUMN IF NOT EXISTS fav BOOLEAN NOT NULL DEFAULT false`;
await sql`ALTER TABLE file_meta ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ`;
// 文件夹：file_meta.folder 存文件夹 id（NULL=根目录，旧文件默认根目录）；
// 文件夹元数据单独一张表，pw_hash 非空即上锁（加密空间），只存哈希不存明文。
await sql`ALTER TABLE file_meta ADD COLUMN IF NOT EXISTS folder TEXT`;
// 分片大文件（>900MB）：parts 存分片清单 JSON [{key,size}...]，桶里每片一个对象；
// 普通文件 parts 为 NULL，行为与以前完全一致。
await sql`ALTER TABLE file_meta ADD COLUMN IF NOT EXISTS parts TEXT`;
// 标签：JSON 数组文本，旧文件默认无标签，兼容加列零迁移。
await sql`ALTER TABLE file_meta ADD COLUMN IF NOT EXISTS tags TEXT NOT NULL DEFAULT '[]'`;
// 存储仓库：local=Prisma 桶（旧文件默认），blomp=Blomp S3；enc_meta 非空=浏览器端到端加密的密文
await sql`ALTER TABLE file_meta ADD COLUMN IF NOT EXISTS storage TEXT NOT NULL DEFAULT 'local'`;
await sql`ALTER TABLE file_meta ADD COLUMN IF NOT EXISTS enc_meta TEXT`;
await sql`
  CREATE TABLE IF NOT EXISTS folders (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    pw_hash TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )
`;
await sql`CREATE TABLE IF NOT EXISTS site_config (key TEXT PRIMARY KEY, value TEXT)`;
// 联系人备份：登录后可见的敏感信息，单独一张表，不进文件搜索/主页。
await sql`
  CREATE TABLE IF NOT EXISTS contacts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    phones TEXT NOT NULL DEFAULT '[]',
    emails TEXT NOT NULL DEFAULT '[]',
    org TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )
`;
// 密码保管器：端到端加密。服务器只存浏览器加密后的密文和盐，
// 永远接触不到主密码和明文（主密码只在用户浏览器内存里派生密钥）。
await sql`
  CREATE TABLE IF NOT EXISTS vault_items (
    id TEXT PRIMARY KEY,
    iv TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )
`;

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

type FileRow = {
  id: string; name: string; mime: string; size: number; created_at: string;
  fav: boolean; deleted_at: string | null; folder: string | null; parts: string | null; tags: string;
  storage?: string; enc_meta?: string | null;
};

async function listFiles(): Promise<FileRow[]> {
  return (await sql`
    SELECT id, name, mime, size, created_at, fav, deleted_at, folder, parts, tags, storage, enc_meta FROM file_meta ORDER BY created_at DESC
  `) as FileRow[];
}

// 分片清单解析：损坏/缺失一律当普通文件处理，不让一条坏数据拖垮整页
type PartInfo = { key: string; size: number };
const PART_KEY_RE = /^chunk[a-z0-9]{10}$/;
function parseParts(raw: string | null): PartInfo[] | null {
  if (!raw) return null;
  try {
    const arr = JSON.parse(raw) as unknown;
    if (!Array.isArray(arr) || !arr.length) return null;
    const out: PartInfo[] = [];
    for (const p of arr) {
      const o = (p ?? {}) as Record<string, unknown>;
      const key = String(o.key ?? "");
      const size = Number(o.size ?? 0);
      if (!PART_KEY_RE.test(key) || !(size > 0)) return null;
      out.push({ key, size });
    }
    return out;
  } catch { return null; }
}

function parseTags(raw: string | null | undefined): string[] {
  try { const a = JSON.parse(raw || '[]'); return Array.isArray(a) ? a.map(String).filter(Boolean).slice(0, 10) : []; }
  catch { return []; }
}

type FolderRow = { id: string; name: string; pw_hash: string | null; created_at: string };

async function listFolders(): Promise<FolderRow[]> {
  return (await sql`SELECT id, name, pw_hash, created_at FROM folders ORDER BY created_at ASC`) as FolderRow[];
}
async function getFolder(id: string): Promise<FolderRow | null> {
  if (!ID_RE.test(id)) return null;
  const rows = (await sql`SELECT id, name, pw_hash, created_at FROM folders WHERE id = ${id}`) as FolderRow[];
  return rows[0] ?? null;
}
function folderPwHash(id: string, pw: string): string {
  return new Bun.CryptoHasher("sha256").update(`folder:${id}:${pw}`).digest("hex");
}

// 文件夹解锁标记：cookie 里记「文件夹id.过期时间.签名」，签名绑定该文件夹当前密码哈希，
// 改/取消密码后旧标记自动失效；退出登录时整条 cookie 清掉，重新上锁。
const UNLOCK_TTL = 12 * 3600; // 解锁有效 12 小时
function unlockSig(id: string, exp: number, pwHash: string): string {
  return new Bun.CryptoHasher("sha256").update(`unlock:${id}:${exp}:${pwHash}`).digest("hex");
}
function unlockedIds(req: Request, folders: FolderRow[]): Set<string> {
  const out = new Set<string>();
  const cookie = req.headers.get("cookie") ?? "";
  const raw = cookie.match(/fs_unlock=([^;]+)/)?.[1];
  if (!raw) return out;
  const now = Math.floor(Date.now() / 1000);
  for (const part of decodeURIComponent(raw).split(",")) {
    const [id, expStr, sig] = part.split(".");
    if (!id || !expStr || !sig) continue;
    const exp = Number(expStr);
    if (!(exp > now)) continue;
    const f = folders.find((x) => x.id === id);
    if (f?.pw_hash && sig === unlockSig(id, exp, f.pw_hash)) out.add(id);
  }
  return out;
}
function unlockCookie(req: Request, entries: string[]): string {
  const https = new URL(req.url).protocol === "https:" || req.headers.get("x-forwarded-proto") === "https";
  return `fs_unlock=${encodeURIComponent(entries.join(","))}; HttpOnly; Path=/; Max-Age=${UNLOCK_TTL}; SameSite=Lax${https ? "; Secure" : ""}`;
}
// 保留现有未过期标记，增删某一个文件夹的解锁状态，生成新 cookie 值
function nextUnlockEntries(req: Request, folders: FolderRow[], changeId: string, grant: FolderRow | null): string[] {
  const cookie = req.headers.get("cookie") ?? "";
  const raw = cookie.match(/fs_unlock=([^;]+)/)?.[1];
  const now = Math.floor(Date.now() / 1000);
  const kept: string[] = [];
  if (raw) {
    for (const part of decodeURIComponent(raw).split(",")) {
      const [id, expStr, sig] = part.split(".");
      if (!id || id === changeId || !expStr || !sig) continue;
      const exp = Number(expStr);
      const f = folders.find((x) => x.id === id);
      if (exp > now && f?.pw_hash && sig === unlockSig(id, exp, f.pw_hash)) kept.push(part);
    }
  }
  if (grant?.pw_hash) {
    const exp = now + UNLOCK_TTL;
    kept.push(`${grant.id}.${exp}.${unlockSig(grant.id, exp, grant.pw_hash)}`);
  }
  return kept;
}
// 某个文件当前是否被上锁文件夹挡住（服务端校验，未解锁一律拒绝查看/下载/操作）
async function fileLockedFor(req: Request, fileId: string): Promise<boolean> {
  const rows = (await sql`SELECT folder FROM file_meta WHERE id = ${fileId}`) as { folder: string | null }[];
  const folderId = rows[0]?.folder;
  if (!folderId) return false;
  const folder = await getFolder(folderId);
  if (!folder?.pw_hash) return false;
  return !unlockedIds(req, [folder]).has(folderId);
}
// 上传/移动目标文件夹校验：不存在或上锁未解锁都拒绝；返回文件夹 id 或 null（根目录）
async function resolveTargetFolder(req: Request, raw: unknown): Promise<{ folder: string | null } | { error: string; status: number }> {
  const id = typeof raw === "string" ? raw.trim() : "";
  if (!id) return { folder: null };
  const folder = await getFolder(id);
  if (!folder) return { error: "文件夹不存在", status: 400 };
  if (folder.pw_hash && !unlockedIds(req, [folder]).has(id))
    return { error: "这个文件夹已上锁，先解锁再操作", status: 403 };
  return { folder: id };
}


// ---------- Blomp 存储仓库（S3 兼容，path-style，SigV4 手写签名无新依赖）----------
// 配置（含密钥）用登录密码哈希派生密钥 AES-GCM 加密后存 site_config，页面只回显尾号。
// 文件本体在 Blomp，下载/预览一律经本服务端代理（登录后、Range 流式），不发直链、无分享链接。
type BlompCfg = { endpoint: string; region: string; bucket: string; accessKey: string; secretKey: string };
const BLOMP_MAX = 5 * 1024 * 1024 * 1024; // Blomp 单对象上限约 5GB
async function cfgKey(): Promise<CryptoKey> {
  const raw = new Bun.CryptoHasher("sha256").update(`storage-config:v1:${adminPwHash}`).digest();
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function loadBlompCfg(): Promise<BlompCfg | null> {
  try {
    const rows = (await sql`SELECT value FROM site_config WHERE key = 'blomp_config_enc'`) as { value: string }[];
    if (!rows.length || !rows[0]!.value) return null;
    const [ivB64, ctB64] = rows[0]!.value.split(".");
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: Buffer.from(ivB64!, "base64") }, await cfgKey(), Buffer.from(ctB64!, "base64"));
    const c = JSON.parse(new TextDecoder().decode(pt)) as BlompCfg;
    return c.bucket && c.accessKey && c.secretKey ? c : null;
  } catch { return null; }
}
async function saveBlompCfg(c: BlompCfg): Promise<void> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await cfgKey(),
    new TextEncoder().encode(JSON.stringify(c)));
  const v = Buffer.from(iv).toString("base64") + "." + Buffer.from(ct).toString("base64");
  await sql`INSERT INTO site_config (key, value) VALUES ('blomp_config_enc', ${v})
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`;
}
function blompMasked(c: BlompCfg | null) {
  return c ? { configured: true, endpoint: c.endpoint, region: c.region, bucket: c.bucket,
    accessKeyTail: c.accessKey.slice(-4), secretSet: true }
    : { configured: false, endpoint: "https://storage.blomp.com", region: "us-east-1", bucket: "",
        accessKeyTail: "", secretSet: false };
}
function sha256hex(data: string): string {
  return new Bun.CryptoHasher("sha256").update(data).digest("hex");
}
function hmac(key: Uint8Array | string, data: string): Uint8Array {
  return new Bun.CryptoHasher("sha256", key as never).update(data).digest() as unknown as Uint8Array;
}
function amzDates() {
  const iso = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  return { amz: iso, day: iso.slice(0, 8) };
}
function blompPath(c: BlompCfg, key: string): string {
  const enc = (x: string) => encodeURIComponent(x).replace(/[!'()*]/g, (ch) => "%" + ch.charCodeAt(0).toString(16).toUpperCase());
  return "/" + enc(c.bucket) + (key ? "/" + key.split("/").map(enc).join("/") : "");
}
function blompSignKey(c: BlompCfg, day: string): Uint8Array {
  let k: Uint8Array = hmac("AWS4" + c.secretKey, day);
  k = hmac(k, c.region); k = hmac(k, "s3"); k = hmac(k, "aws4_request");
  return k;
}
async function blompFetch(c: BlompCfg, method: string, key: string,
  opts: { body?: BodyInit | null; headers?: Record<string, string>; range?: string | null; query?: Record<string,string> } = {}): Promise<Response> {
  const { amz, day } = amzDates();
  const url = new URL(c.endpoint.replace(/\/$/, "") + blompPath(c, key));
  const queryStr = opts.query ? new URLSearchParams(Object.entries(opts.query).sort(([a],[b])=>a<b?-1:1)).toString() : "";
  if (queryStr) url.search = queryStr;
  const headers: Record<string, string> = {
    ...(opts.headers ?? {}),
    "x-amz-content-sha256": "UNSIGNED-PAYLOAD", "x-amz-date": amz,
  };
  if (opts.range) headers["range"] = opts.range;
  const signedNames = ["host", ...Object.keys(headers).map((h) => h.toLowerCase())].sort();
  const canonHeaders = signedNames.map((h) => `${h}:${h === "host" ? url.host : headers[Object.keys(headers).find((k) => k.toLowerCase() === h)!]!.trim()}\n`).join("");
  const canon = [method, url.pathname, queryStr, canonHeaders, signedNames.join(";"), "UNSIGNED-PAYLOAD"].join("\n");
  const scope = `${day}/${c.region}/s3/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", amz, scope, sha256hex(canon)].join("\n");
  const sig = Buffer.from(hmac(blompSignKey(c, day), toSign)).toString("hex");
  headers["authorization"] = `AWS4-HMAC-SHA256 Credential=${c.accessKey}/${scope}, SignedHeaders=${signedNames.join(";")}, Signature=${sig}`;
  return fetch(url, { method, headers, body: opts.body ?? undefined,
    // @ts-ignore 流式请求体需要 duplex
    duplex: opts.body && typeof opts.body === "object" && "pipeThrough" in (opts.body as object) ? "half" : undefined });
}
function blompPresign(c: BlompCfg, method: string, key: string, expiresIn = 3600, extraQuery: Record<string,string> = {}): string {
  const { amz, day } = amzDates();
  const url = new URL(c.endpoint.replace(/\/$/, "") + blompPath(c, key));
  const scope = `${day}/${c.region}/s3/aws4_request`;
  const q = new URLSearchParams({
    ...extraQuery,
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256", "X-Amz-Credential": `${c.accessKey}/${scope}`,
    "X-Amz-Date": amz, "X-Amz-Expires": String(expiresIn), "X-Amz-SignedHeaders": "host",
  });
  q.sort();
  const canon = [method, url.pathname, q.toString(), `host:${url.host}\n`, "host", "UNSIGNED-PAYLOAD"].join("\n");
  const toSign = ["AWS4-HMAC-SHA256", amz, scope, sha256hex(canon)].join("\n");
  q.set("X-Amz-Signature", Buffer.from(hmac(blompSignKey(c, day), toSign)).toString("hex"));
  return url.origin + url.pathname + "?" + q.toString();
}
async function blompHead(c: BlompCfg, key: string): Promise<{ ok: boolean; size: number; status: number }> {
  const r = await blompFetch(c, "HEAD", key);
  return { ok: r.ok, size: Number(r.headers.get("content-length") || 0), status: r.status };
}
async function blompDelete(key: string): Promise<void> {
  const c = await loadBlompCfg();
  if (!c) throw new Error("Blomp 仓库未配置，无法删除该文件");
  const r = await blompFetch(c, "DELETE", key);
  if (!r.ok && r.status !== 404) throw new Error("Blomp 删除失败（" + r.status + "）");
}
function parseBlompBody(body: Record<string, unknown>, old: BlompCfg | null): BlompCfg | { error: string } {
  const endpoint = String(body.endpoint ?? old?.endpoint ?? "https://storage.blomp.com").trim().replace(/\/$/, "");
  const region = String(body.region ?? old?.region ?? "us-east-1").trim() || "us-east-1";
  const bucket = String(body.bucket ?? old?.bucket ?? "").trim();
  const accessKey = String(body.accessKey ?? "").trim() || old?.accessKey || "";
  const secretKey = String(body.secretKey ?? "").trim() || old?.secretKey || "";
  let u: URL;
  try { u = new URL(endpoint); } catch { return { error: "Endpoint 不是有效网址，检查后重试" }; }
  if (u.protocol !== "https:") return { error: "Endpoint 必须以 https:// 开头" };
  if (!bucket) return { error: "还没填 Bucket 名称" };
  if (!accessKey || !secretKey) return { error: "还没填 Access Key / Secret Key" };
  return { endpoint, region, bucket, accessKey, secretKey };
}
async function blompTest(c: BlompCfg): Promise<{ ok: boolean; error?: string }> {
  try {
    const r = await blompFetch(c, "HEAD", "");
    if (r.ok) return { ok: true };
    if (r.status === 403) return { ok: false, error: "Blomp 拒绝访问（403）：多半是 Key 不对或 Bucket 名不对，核对后重试" };
    if (r.status === 404) return { ok: false, error: "找不到这个 Bucket（404）：核对 Bucket 名称后重试" };
    return { ok: false, error: "连接失败（" + r.status + "），稍后再试" };
  } catch { return { ok: false, error: "连不上 Blomp，检查 Endpoint 和网络后重试" }; }
}
async function handleStorageConfigGet(): Promise<Response> {
  return Response.json({ ok: true, blomp: blompMasked(await loadBlompCfg()) });
}
async function handleStorageConfigSave(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
  const old = await loadBlompCfg();
  const parsed = parseBlompBody(body, old);
  if ("error" in parsed) return Response.json({ error: parsed.error }, { status: 400 });
  await saveBlompCfg(parsed);
  return Response.json({ ok: true, blomp: blompMasked(parsed) });
}
async function handleStorageTest(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
  const old = await loadBlompCfg();
  const parsed = parseBlompBody(body, old);
  if ("error" in parsed) return Response.json({ error: parsed.error }, { status: 400 });
  const t = await blompTest(parsed);
  if (!t.ok) return Response.json({ error: t.error }, { status: 400 });
  return Response.json({ ok: true, message: "连接成功，Bucket 可访问" });
}
function parseEncMeta(raw: unknown): string | null {
  if (!raw) return null;
  try {
    const o = (typeof raw === "string" ? JSON.parse(raw) : raw) as Record<string, unknown>;
    const salt = String(o.salt ?? ""), iv = String(o.iv ?? "");
    if (!/^[A-Za-z0-9+/=]{8,64}$/.test(salt) || !/^[A-Za-z0-9+/=]{8,64}$/.test(iv)) return null;
    return JSON.stringify({ v: 1, salt, iv, iter: Math.min(600000, Math.max(50000, Number(o.iter ?? 210000))) });
  } catch { return null; }
}

// ---------- 桌面图标（512x512 蓝紫渐变白云，base64 内嵌，部署不依赖外部文件） ----------
const ICON_B64 =
  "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" +
  "H2e10Gr/ynz6AAAAAElFTkSuQmCC";
const ICON_BYTES = Uint8Array.from(atob(ICON_B64), (c) => c.charCodeAt(0));
// 两个页面共用的图标/PWA 头：加到主屏幕时用这张图，名称「我的云盘」
const ICON_HEAD = `<link rel="apple-touch-icon" href="/icon.png">
<link rel="icon" type="image/png" href="/icon.png">
<link rel="manifest" href="/manifest.webmanifest">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="我的云盘">
<meta name="apple-mobile-web-app-status-bar-style" content="default">
<meta name="theme-color" content="#2563eb">`;

// ---------- 主题（清爽蓝 / 深夜黑 / 暖阳橙 / 薄荷绿，偏好存 localStorage） ----------
const THEME_HEAD = `<script>
try { var t = localStorage.getItem('drive-theme'); if (t) document.documentElement.dataset.theme = t; } catch (e) {}
</script>
<style>
  :root, html[data-theme="blue"] {
    color-scheme: light;
    --text: #1e293b; --text-strong: #0f172a; --text-soft: #475569;
    --muted: #64748b; --faint: #94a3b8; --faint2: #a8b6c8; --foot: rgba(51,65,85,.55);
    --card: #fff; --card-soft: rgba(255,255,255,.9);
    --bg: #f4f6fb; --surface: #fff;
    --card-auth: rgba(255,255,255,.88); --card-auth-border: rgba(255,255,255,.75);
    --border: #e2e8f0; --border-soft: #e6edf6; --input-bg: rgba(248,250,252,.9);
    --thumb-bg: #e8eef7; --mini-bg: #f6f9fd; --mini-hover-bg: #eff6ff;
    --accent-border: #93c5fd; --accent-text: #1d4ed8; --focus-ring: rgba(59,130,246,.15);
    --grad-brand: linear-gradient(140deg, #38bdf8 0%, #2563eb 55%, #7c3aed 115%);
    --grad-btn: linear-gradient(135deg, #3b82f6, #2563eb 55%, #6d28d9 130%);
    --grad-tab: linear-gradient(135deg, #3b82f6, #2563eb);
    --grad-stats: linear-gradient(128deg, #0ea5e9 0%, #2563eb 52%, #7c3aed 125%);
    --grad-progress: linear-gradient(90deg, #38bdf8, #2563eb);
    --shadow-accent: rgba(37,99,235,.35); --shadow-accent-soft: rgba(37,99,235,.14);
    --shadow-card: rgba(15,40,80,.06); --shadow-card-hover: rgba(15,40,80,.12);
    --auth-bg:
      radial-gradient(560px 380px at 12% 8%, rgba(56,189,248,.38), transparent 62%),
      radial-gradient(640px 440px at 88% 88%, rgba(167,139,250,.34), transparent 62%),
      radial-gradient(480px 320px at 82% 12%, rgba(45,212,191,.26), transparent 60%),
      linear-gradient(150deg, #dbeafe 0%, #e0e7ff 46%, #f3e8ff 100%);
    --home-bg:
      radial-gradient(700px 340px at 8% -60px, rgba(56,189,248,.20), transparent 62%),
      radial-gradient(760px 380px at 96% -80px, rgba(167,139,250,.18), transparent 62%),
      linear-gradient(180deg, #eef4ff 0%, #f4f6fb 240px, #f4f6fb 100%);
    --drop-bg: linear-gradient(160deg, rgba(219,234,254,.75), rgba(237,233,254,.65));
    --drop-bg-hover: linear-gradient(160deg, #dbeafe, #ede9fe);
    --noimg-bg: linear-gradient(150deg, #eef4ff, #f1eafd);
    --banner-bg: #ecfdf5; --banner-border: #a7f3d0; --banner-text: #065f46;
  }
  html[data-theme="dark"] {
    color-scheme: dark;
    --text: #dbe4f0; --text-strong: #f1f5f9; --text-soft: #aebdd2;
    --muted: #8fa1b8; --faint: #64748b; --faint2: #5b6b82; --foot: rgba(148,163,184,.6);
    --card: #16202f; --card-soft: rgba(22,32,47,.92);
    --bg: #0a0f1a; --surface: #16202f;
    --card-auth: rgba(17,25,40,.88); --card-auth-border: rgba(148,163,184,.22);
    --border: rgba(148,163,184,.28); --border-soft: rgba(148,163,184,.18);
    --input-bg: rgba(10,16,28,.85);
    --thumb-bg: #1c2939; --mini-bg: #1a2637; --mini-hover-bg: #223349;
    --accent-border: #2563eb; --accent-text: #7dd3fc; --focus-ring: rgba(56,189,248,.22);
    --grad-brand: linear-gradient(140deg, #38bdf8 0%, #2563eb 55%, #7c3aed 115%);
    --grad-btn: linear-gradient(135deg, #2563eb, #1d4ed8 55%, #6d28d9 130%);
    --grad-tab: linear-gradient(135deg, #2563eb, #1d4ed8);
    --grad-stats: linear-gradient(128deg, #0369a1 0%, #1e40af 52%, #5b21b6 125%);
    --grad-progress: linear-gradient(90deg, #38bdf8, #2563eb);
    --shadow-accent: rgba(37,99,235,.45); --shadow-accent-soft: rgba(37,99,235,.25);
    --shadow-card: rgba(0,0,0,.35); --shadow-card-hover: rgba(0,0,0,.5);
    --auth-bg:
      radial-gradient(560px 380px at 12% 8%, rgba(14,116,233,.28), transparent 62%),
      radial-gradient(640px 440px at 88% 88%, rgba(109,40,217,.26), transparent 62%),
      radial-gradient(480px 320px at 82% 12%, rgba(13,148,136,.18), transparent 60%),
      linear-gradient(150deg, #0a1120 0%, #0d1526 52%, #131022 100%);
    --home-bg:
      radial-gradient(700px 340px at 8% -60px, rgba(14,116,233,.16), transparent 62%),
      radial-gradient(760px 380px at 96% -80px, rgba(109,40,217,.14), transparent 62%),
      linear-gradient(180deg, #0c1424 0%, #0a0f1a 240px, #0a0f1a 100%);
    --drop-bg: linear-gradient(160deg, rgba(23,37,58,.85), rgba(30,27,58,.8));
    --drop-bg-hover: linear-gradient(160deg, #1a2c47, #262152);
    --noimg-bg: linear-gradient(150deg, #1a2a42, #241f45);
    --banner-bg: rgba(6,78,59,.35); --banner-border: rgba(52,211,153,.4); --banner-text: #6ee7b7;
  }
  html[data-theme="orange"] {
    color-scheme: light;
    --text: #3d2c22; --text-strong: #2b1a10; --text-soft: #6b5244;
    --muted: #96765f; --faint: #c2a48d; --faint2: #cbb09a; --foot: rgba(107,82,68,.55);
    --card: #fff; --card-soft: rgba(255,255,255,.92);
    --bg: #fdf8f2; --surface: #fff;
    --card-auth: rgba(255,251,245,.9); --card-auth-border: rgba(255,255,255,.8);
    --border: #f3e2d3; --border-soft: #f7e9da; --input-bg: rgba(255,248,240,.92);
    --thumb-bg: #fbeedd; --mini-bg: #fff8f1; --mini-hover-bg: #ffedd5;
    --accent-border: #fdba74; --accent-text: #c2410c; --focus-ring: rgba(249,115,22,.16);
    --grad-brand: linear-gradient(140deg, #fbbf24 0%, #f97316 55%, #dc2626 115%);
    --grad-btn: linear-gradient(135deg, #fb923c, #ea580c 55%, #b91c1c 130%);
    --grad-tab: linear-gradient(135deg, #fb923c, #ea580c);
    --grad-stats: linear-gradient(128deg, #f59e0b 0%, #ea580c 52%, #dc2626 125%);
    --grad-progress: linear-gradient(90deg, #fbbf24, #ea580c);
    --shadow-accent: rgba(234,88,12,.35); --shadow-accent-soft: rgba(234,88,12,.14);
    --shadow-card: rgba(90,45,10,.07); --shadow-card-hover: rgba(90,45,10,.13);
    --auth-bg:
      radial-gradient(560px 380px at 12% 8%, rgba(251,191,36,.4), transparent 62%),
      radial-gradient(640px 440px at 88% 88%, rgba(244,114,182,.28), transparent 62%),
      radial-gradient(480px 320px at 82% 12%, rgba(249,115,22,.3), transparent 60%),
      linear-gradient(150deg, #fef3c7 0%, #ffedd5 46%, #ffe4e6 100%);
    --home-bg:
      radial-gradient(700px 340px at 8% -60px, rgba(251,191,36,.22), transparent 62%),
      radial-gradient(760px 380px at 96% -80px, rgba(249,115,22,.16), transparent 62%),
      linear-gradient(180deg, #fff7ea 0%, #fdf8f2 240px, #fdf8f2 100%);
    --drop-bg: linear-gradient(160deg, rgba(254,243,199,.8), rgba(255,228,230,.7));
    --drop-bg-hover: linear-gradient(160deg, #fef3c7, #ffe4e6);
    --noimg-bg: linear-gradient(150deg, #fff7ea, #ffeef0);
    --banner-bg: #ecfdf5; --banner-border: #a7f3d0; --banner-text: #065f46;
  }
  html[data-theme="mint"] {
    color-scheme: light;
    --text: #1c3530; --text-strong: #0b2420; --text-soft: #40635c;
    --muted: #62857d; --faint: #93b5ad; --faint2: #a7c4bd; --foot: rgba(64,99,92,.55);
    --card: #fff; --card-soft: rgba(255,255,255,.92);
    --bg: #f3faf7; --surface: #fff;
    --card-auth: rgba(245,255,251,.9); --card-auth-border: rgba(255,255,255,.8);
    --border: #d3ece5; --border-soft: #e2f2ec; --input-bg: rgba(240,253,249,.92);
    --thumb-bg: #dcf2ec; --mini-bg: #f2fbf8; --mini-hover-bg: #ccfbf1;
    --accent-border: #5eead4; --accent-text: #0f766e; --focus-ring: rgba(20,184,166,.16);
    --grad-brand: linear-gradient(140deg, #2dd4bf 0%, #0d9488 55%, #059669 115%);
    --grad-btn: linear-gradient(135deg, #14b8a6, #0d9488 55%, #047857 130%);
    --grad-tab: linear-gradient(135deg, #14b8a6, #0d9488);
    --grad-stats: linear-gradient(128deg, #14b8a6 0%, #0d9488 52%, #059669 125%);
    --grad-progress: linear-gradient(90deg, #2dd4bf, #0d9488);
    --shadow-accent: rgba(13,148,136,.35); --shadow-accent-soft: rgba(13,148,136,.14);
    --shadow-card: rgba(8,60,50,.07); --shadow-card-hover: rgba(8,60,50,.13);
    --auth-bg:
      radial-gradient(560px 380px at 12% 8%, rgba(45,212,191,.38), transparent 62%),
      radial-gradient(640px 440px at 88% 88%, rgba(52,211,153,.32), transparent 62%),
      radial-gradient(480px 320px at 82% 12%, rgba(163,230,53,.24), transparent 60%),
      linear-gradient(150deg, #ccfbf1 0%, #d1fae5 46%, #ecfccb 100%);
    --home-bg:
      radial-gradient(700px 340px at 8% -60px, rgba(45,212,191,.2), transparent 62%),
      radial-gradient(760px 380px at 96% -80px, rgba(52,211,153,.16), transparent 62%),
      linear-gradient(180deg, #ecfdf7 0%, #f3faf7 240px, #f3faf7 100%);
    --drop-bg: linear-gradient(160deg, rgba(204,251,241,.8), rgba(209,250,229,.7));
    --drop-bg-hover: linear-gradient(160deg, #ccfbf1, #d1fae5);
    --noimg-bg: linear-gradient(150deg, #ecfdf7, #e7f9ee);
    --banner-bg: #ecfdf5; --banner-border: #a7f3d0; --banner-text: #065f46;
  }
  .theme-dots { display: flex; gap: 7px; align-items: center; flex-shrink: 0; }
  .theme-dot {
    width: 20px; height: 20px; border-radius: 50%; padding: 0; cursor: pointer;
    border: 2px solid rgba(255,255,255,.85);
    box-shadow: 0 2px 7px rgba(15,23,42,.22), inset 0 1px 0 rgba(255,255,255,.5);
    transition: transform .14s, border-color .14s;
  }
  .theme-dot:hover { transform: scale(1.15); }
  .theme-dot.on { border-color: var(--text-strong); transform: scale(1.14); }
  .td-blue { background: linear-gradient(135deg, #38bdf8, #2563eb 60%, #7c3aed); }
  .td-dark { background: linear-gradient(135deg, #334155, #0f172a 60%, #1e1b4b); }
  .td-orange { background: linear-gradient(135deg, #fbbf24, #f97316 60%, #dc2626); }
  .td-mint { background: linear-gradient(135deg, #2dd4bf, #0d9488 60%, #059669); }
  @media (max-width: 560px) { .theme-dots { gap: 6px; } .theme-dot { width: 18px; height: 18px; } }
</style>`;

const THEME_DOTS = `<span class="theme-dots" title="切换主题">
    <button type="button" class="theme-dot td-blue" data-theme-set="blue" title="清爽蓝" aria-label="清爽蓝主题"></button>
    <button type="button" class="theme-dot td-dark" data-theme-set="dark" title="深夜黑" aria-label="深夜黑主题"></button>
    <button type="button" class="theme-dot td-orange" data-theme-set="orange" title="暖阳橙" aria-label="暖阳橙主题"></button>
    <button type="button" class="theme-dot td-mint" data-theme-set="mint" title="薄荷绿" aria-label="薄荷绿主题"></button>
  </span>`;

const THEME_WIRE = `<script>
(function () {
  var dots = document.querySelectorAll('[data-theme-set]');
  function mark() {
    var cur = document.documentElement.dataset.theme || 'blue';
    dots.forEach(function (d) { d.classList.toggle('on', d.dataset.themeSet === cur); });
  }
  dots.forEach(function (d) {
    d.addEventListener('click', function () {
      document.documentElement.dataset.theme = d.dataset.themeSet;
      try { localStorage.setItem('drive-theme', d.dataset.themeSet); } catch (e) {}
      mark();
    });
  });
  mark();
})();
</script>`;

// ---------- 登录 / 首次设置密码页 ----------
function renderAuthPage(mode: "login" | "setup", error = ""): Response {
  const isSetup = mode === "setup";
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
${ICON_HEAD}
<title>${isSetup ? "设置密码" : "登录"} · 我的云盘</title>
${THEME_HEAD}
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  input, button, textarea, select { font-family: inherit; }
  body {
    min-height: 100vh; min-height: 100dvh;
    font-family: "Microsoft YaHei", "微软雅黑", "PingFang SC", "Hiragino Sans GB", "Noto Sans SC", sans-serif;
    color: var(--text);
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    padding: 22px 18px;
    background: var(--auth-bg);
  }
  .card {
    width: min(400px, 100%);
    background: var(--card-auth);
    backdrop-filter: blur(18px) saturate(1.4);
    -webkit-backdrop-filter: blur(18px) saturate(1.4);
    border: 1px solid var(--card-auth-border);
    border-radius: 24px;
    padding: 40px 34px 30px;
    box-shadow: 0 24px 60px var(--shadow-accent-soft), 0 4px 16px var(--shadow-accent-soft);
    text-align: center;
  }
  @media (max-width: 480px) { .card { padding: 34px 24px 26px; border-radius: 22px; } }
  .brand {
    width: 68px; height: 68px; margin: 0 auto 16px;
    border-radius: 20px;
    background: var(--grad-brand);
    box-shadow: 0 12px 26px var(--shadow-accent), inset 0 1px 0 rgba(255,255,255,.45);
    display: flex; align-items: center; justify-content: center;
  }
  .brand svg { width: 38px; height: 38px; }
  h1 { font-size: 23px; font-weight: 700; letter-spacing: .5px; color: var(--text-strong); margin-bottom: 8px; }
  .sub { color: var(--muted); font-size: 13.5px; line-height: 1.75; margin-bottom: 26px; }
  .field { position: relative; margin-bottom: 14px; }
  .field .ico {
    position: absolute; left: 15px; top: 50%; transform: translateY(-50%);
    font-size: 15px; opacity: .45; pointer-events: none;
  }
  input {
    width: 100%; border: 1.5px solid var(--border); background: var(--input-bg);
    border-radius: 14px; padding: 14px 16px 14px 42px; font-size: 15px; outline: none;
    transition: border-color .18s, box-shadow .18s, background .18s; color: var(--text-strong);
  }
  input::placeholder { color: var(--faint); }
  input:focus { border-color: var(--accent-border); background: var(--card); box-shadow: 0 0 0 4px var(--focus-ring); }
  button {
    width: 100%; border: 0; border-radius: 14px; padding: 14px; margin-top: 4px;
    font-size: 15.5px; font-weight: 600; letter-spacing: 2px; color: #fff; cursor: pointer;
    background: var(--grad-btn);
    box-shadow: 0 10px 24px var(--shadow-accent);
    transition: transform .12s, box-shadow .18s, filter .18s;
  }
  button:hover { filter: brightness(1.06); box-shadow: 0 12px 28px var(--shadow-accent); }
  button:active { transform: translateY(1px) scale(.995); }
  .err { color: #dc2626; font-size: 13px; min-height: 20px; margin-top: 14px; }
  .foot { margin-top: 22px; color: var(--foot); font-size: 12px; letter-spacing: 1px; text-align: center; }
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
<div style="margin-top:14px">${THEME_DOTS}</div>
${THEME_WIRE}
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
  // 退出登录同时清掉文件夹解锁标记，所有上锁文件夹重新上锁
  const headers = new Headers({ location: "/" });
  headers.append("set-cookie", "fs_admin=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax");
  headers.append("set-cookie", "fs_unlock=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax");
  return new Response(null, { status: 303, headers });
}

// 修改登录密码（必须已登录 + 输对旧密码；私人云盘不允许取消密码）
async function handleChangePassword(req: Request): Promise<Response> {
  const form = await req.formData().catch(() => null);
  const oldPw = String(form?.get("old") ?? "");
  const newPw = String(form?.get("new") ?? "");
  if (hashPassword(oldPw) !== adminPwHash) return Response.redirect(new URL("/?pwerr=1", req.url), 303);
  if (newPw.length < 6) return Response.redirect(new URL("/?pwshort=1", req.url), 303);
  const blompCfgBefore = await loadBlompCfg(); // 配置加密绑旧密码哈希，改密后用新哈希重加密
  adminPwHash = hashPassword(newPw);
  if (blompCfgBefore) { try { await saveBlompCfg(blompCfgBefore); } catch {} }
  await sql`INSERT INTO site_config (key, value) VALUES ('admin_password', ${adminPwHash}) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`;
  return new Response(null, { status: 303, headers: { location: "/?pwok=1", "set-cookie": sessionCookie(req) } });
}

// ---------- 云盘主页 ----------
async function renderHome(req: Request, url: URL): Promise<Response> {
  const [files, folders] = await Promise.all([listFiles(), listFolders()]);
  const unlocked = unlockedIds(req, folders);
  const lockedIds = new Set(folders.filter((f) => f.pw_hash && !unlocked.has(f.id)).map((f) => f.id));
  // 上锁且未解锁文件夹里的文件，服务端根本不下发到页面（主页/媒体/搜索自然看不到）
  const visible = files.filter((f) => !f.folder || !lockedIds.has(f.folder));
  const data = visible.map((f) => ({
    id: f.id,
    name: f.name,
    mime: f.mime,
    size: Number(f.size),
    created: new Date(f.created_at).getTime(),
    fav: !!f.fav,
    deleted: f.deleted_at ? new Date(f.deleted_at).getTime() : 0,
    folder: f.folder || "",
    chunked: !!parseParts(f.parts),
    tags: parseTags(f.tags),
    storage: f.storage === "blomp" ? "blomp" : "local",
    enc: !!f.enc_meta,
    encMeta: f.enc_meta ? JSON.parse(f.enc_meta) : null,
  }));
  // 文件夹卡片要显示文件数/大小（含上锁文件夹，只给汇总不给文件明细；回收站不计入）
  const folderData = folders.map((fo) => {
    const inside = files.filter((f) => f.folder === fo.id && !f.deleted_at);
    return {
      id: fo.id,
      name: fo.name,
      locked: !!fo.pw_hash,
      unlocked: unlocked.has(fo.id),
      count: inside.length,
      size: inside.reduce((s, f) => s + Number(f.size), 0),
    };
  });
  // 嵌入 JSON 时转义 </script> 等危险序列，文件名再怪也冲不破页面
  const repoJson = JSON.stringify(blompMasked(await loadBlompCfg())).replace(/</g, "\\u003c");
  const dataJson = JSON.stringify(data).replace(/</g, "\\u003c");
  const foldersJson = JSON.stringify(folderData).replace(/</g, "\\u003c");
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
${ICON_HEAD}
<title>我的云盘</title>
${THEME_HEAD}
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  input, button, textarea, select { font-family: inherit; }
  body {
    font-family: "Microsoft YaHei", "微软雅黑", "PingFang SC", "Hiragino Sans GB", "Noto Sans SC", sans-serif;
    color: var(--text); min-height: 100vh;
    background: var(--home-bg);
  }
  .wrap { max-width: 960px; margin: 0 auto; padding: 20px 14px 60px; }
  header { display: flex; align-items: center; gap: 12px; margin-bottom: 16px; }
  header .brand {
    width: 44px; height: 44px; border-radius: 13px; flex-shrink: 0;
    background: var(--grad-brand);
    box-shadow: 0 8px 18px var(--shadow-accent), inset 0 1px 0 rgba(255,255,255,.45);
    display: flex; align-items: center; justify-content: center;
  }
  header .brand svg { width: 25px; height: 25px; }
  header h1 { font-size: 21px; font-weight: 700; color: var(--text-strong); letter-spacing: .5px; }
  header .tagline { font-size: 12px; color: var(--faint); margin-top: 1px; }
  header .spacer { flex: 1; }
  .ghost {
    border: 1px solid var(--border); background: var(--card-soft);
    border-radius: 999px; padding: 8px 16px; font-size: 13px; cursor: pointer; color: var(--text-soft);
    transition: all .15s;
  }
  .ghost:hover { border-color: var(--accent-border); color: var(--accent-text); }
  .stats {
    position: relative; overflow: hidden;
    background: var(--grad-stats);
    color: #fff; border-radius: 20px; padding: 22px 24px; margin-bottom: 14px;
    display: flex; gap: 34px; flex-wrap: wrap;
    box-shadow: 0 16px 36px var(--shadow-accent);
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
  #banner { display: ${banner ? "block" : "none"}; background: var(--banner-bg); border: 1px solid var(--banner-border); color: var(--banner-text); border-radius: 14px; padding: 11px 16px; font-size: 13.5px; margin-bottom: 14px; }
  #drop {
    border: 2px dashed var(--accent-border); border-radius: 20px; padding: 30px 18px; text-align: center;
    cursor: pointer; margin-bottom: 14px; transition: all .18s;
    background: var(--drop-bg);
  }
  #drop:hover, #drop.over { border-color: var(--accent-border); background: var(--drop-bg-hover); box-shadow: 0 10px 26px var(--shadow-accent-soft); }
  #drop .big { font-size: 16px; font-weight: 600; color: var(--accent-text); margin-bottom: 5px; }
  #drop .small { font-size: 12.5px; color: var(--muted); }
  #uploads { display: none; background: var(--card); border-radius: 16px; padding: 16px 18px; margin-bottom: 14px; box-shadow: 0 4px 18px var(--shadow-card); }
  .up-row { margin-bottom: 11px; font-size: 13px; }
  .up-row:last-child { margin-bottom: 0; }
  .up-top { display: flex; justify-content: space-between; gap: 10px; margin-bottom: 6px; }
  .up-name { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .up-pct { color: var(--accent-text); flex-shrink: 0; font-weight: 600; }
  .up-bar { height: 8px; background: var(--thumb-bg); border-radius: 99px; overflow: hidden; }
  .up-fill { height: 100%; width: 0%; border-radius: 99px; background: var(--grad-progress); transition: width .2s; }
  .up-row.err .up-pct { color: #dc2626; }
  .up-row.err .up-fill { background: #dc2626; }
  .toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 6px; }
  .searchbar { margin-bottom: 14px; }
  .searchbar #search { flex: 1; width: 100%; }
  .tab {
    border: 1px solid var(--border); background: var(--card-soft);
    border-radius: 999px; padding: 8px 18px; font-size: 13.5px; cursor: pointer; color: var(--text-soft);
    transition: all .15s;
  }
  .tab:hover { border-color: var(--accent-border); color: var(--accent-text); }
  .tab.on {
    background: var(--grad-tab); border-color: transparent; color: #fff;
    font-weight: 600; box-shadow: 0 6px 16px var(--shadow-accent);
  }
  #search {
    flex: 1; min-width: 140px; border: 1px solid var(--border); border-radius: 999px;
    padding: 9px 18px; font-size: 13.5px; outline: none; background: var(--card-soft);
    transition: border-color .15s, box-shadow .15s;
  }
  #search:focus { border-color: var(--accent-border); box-shadow: 0 0 0 4px var(--focus-ring); }
  .month { font-size: 15.5px; font-weight: 700; margin: 24px 2px 12px; color: var(--text-strong); }
  .month .cnt { font-size: 12px; color: var(--faint2); font-weight: 400; margin-left: 7px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 13px; }
  @media (max-width: 560px) { .grid { grid-template-columns: repeat(3, 1fr); gap: 9px; } .stats { gap: 22px; padding: 19px 20px; } }
  .tile {
    background: var(--card); border-radius: 16px; overflow: hidden;
    box-shadow: 0 3px 14px var(--shadow-card); transition: transform .16s, box-shadow .16s;
  }
  .tile:hover { transform: translateY(-2px); box-shadow: 0 10px 26px var(--shadow-card-hover); }
  .thumb { position: relative; aspect-ratio: 1; background: var(--thumb-bg); cursor: pointer; overflow: hidden; }
  .thumb img, .thumb video { width: 100%; height: 100%; object-fit: cover; display: block; }
  .thumb .play {
    position: absolute; inset: 0; display: flex; align-items: center; justify-content: center;
    color: #fff; font-size: 30px; pointer-events: none;
    background: radial-gradient(46px 46px at 50% 50%, rgba(15,23,42,.42), transparent 72%);
    text-shadow: 0 2px 10px rgba(0,0,0,.5);
  }
  .thumb .noimg { width: 100%; height: 100%; display: flex; align-items: center; justify-content: center; font-size: 34px; background: var(--noimg-bg); }
  .tile-meta { padding: 9px 11px 11px; }
  .tile-name { font-size: 12.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: var(--text-soft); }
  .tile-sub { font-size: 11.5px; color: var(--faint2); margin: 3px 0 8px; }
  .tile-btns { display: flex; gap: 6px; }
  /* MEGA 式卡片：··· 操作 + 长按多选 */
  .tile, .row { position: relative; -webkit-touch-callout: none; -webkit-user-select: none; user-select: none; }
  .thumb img, .thumb video { -webkit-touch-callout: none; -webkit-user-drag: none; }
  .tile-meta { display: flex; align-items: flex-end; gap: 2px; }
  .tile-meta .tm { flex: 1; min-width: 0; }
  .tile-sub { margin-bottom: 0 !important; }
  .dots {
    flex-shrink: 0; width: 34px; height: 28px; border: 0; background: transparent; cursor: pointer;
    color: var(--faint); font-size: 17px; font-weight: 700; letter-spacing: 1px; border-radius: 9px; line-height: 1;
  }
  .dots:hover { background: var(--mini-hover-bg); color: var(--accent-text); }
  .row .dots { width: 40px; height: 40px; font-size: 19px; }
  .sel-check {
    position: absolute; top: 7px; left: 7px; z-index: 3; width: 25px; height: 25px; border-radius: 50%;
    border: 2px solid rgba(255,255,255,.95); background: rgba(10,18,32,.35); color: #fff;
    display: none; align-items: center; justify-content: center; font-size: 14px; font-weight: 700;
    box-shadow: 0 2px 8px rgba(0,0,0,.3); pointer-events: none;
  }
  body.selecting .sel-check { display: flex; }
  .tile.selected, .row.selected { outline: 2.5px solid var(--accent-text); outline-offset: -2.5px; }
  .tile.selected .sel-check, .row.selected .sel-check { background: var(--grad-tab); border-color: #fff; }
  .row .sel-check { position: static; flex-shrink: 0; border-color: var(--border); background: var(--mini-bg); color: transparent; box-shadow: none; }
  .row.selected .sel-check { color: #fff; }
  body.selecting .star { display: none; }
  #act-mask { position: fixed; inset: 0; background: rgba(8,14,26,.45); z-index: 64; opacity: 0; pointer-events: none; transition: opacity .22s; }
  #act-mask.open { opacity: 1; pointer-events: auto; }
  #editor { position: fixed; inset: 0; z-index: 90; background: var(--bg, #f4f6fb); display: none; flex-direction: column; }
  #editor.open { display: flex; }
  #editor .ed-bar { display: flex; align-items: center; gap: 8px; padding: 14px 16px; }
  #editor .ed-name { font-weight: 700; font-size: 16px; margin-right: auto; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  #ed-text { flex: 1; margin: 0 16px 16px; padding: 14px; border: 1px solid var(--border); border-radius: 14px; background: var(--surface, #fff); color: var(--text); font-size: 15px; line-height: 1.6; resize: none; outline: none; }
  #office-editor { position: fixed; inset: 0; z-index: 91; background: var(--bg, #f4f6fb); display: none; flex-direction: column; }
  #office-editor.open { display: flex; }
  #office-editor .ed-bar { display: flex; align-items: center; gap: 8px; padding: 14px 16px; }
  #office-editor .ed-name { font-weight: 700; font-size: 16px; margin-right: auto; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  #off-body { flex: 1; overflow-y: auto; padding: 0 16px calc(20px + env(safe-area-inset-bottom)); max-width: 820px; width: 100%; margin: 0 auto; box-sizing: border-box; }
  .off-hint { font-size: 13px; color: var(--faint); line-height: 1.7; margin: 0 0 14px; }
  .off-group { font-size: 15px; font-weight: 700; color: var(--text-strong); margin: 20px 0 10px; }
  .off-seg { margin-bottom: 10px; }
  .off-ref { font-size: 12px; color: var(--faint); margin-bottom: 4px; }
  .off-input { width: 100%; box-sizing: border-box; padding: 11px 13px; border: 1px solid var(--border); border-radius: 12px; background: var(--surface, #fff); color: var(--text); font-size: 15px; line-height: 1.6; resize: vertical; outline: none; font-family: inherit; }
  .off-input:focus { border-color: var(--accent-text); }
  .off-state { text-align: center; color: var(--faint); padding: 48px 20px; line-height: 1.9; font-size: 15px; }
  #act-sheet {
    position: fixed; left: 50%; transform: translate(-50%, 24px); z-index: 65;
    bottom: calc(16px + env(safe-area-inset-bottom));
    width: min(440px, calc(100vw - 28px)); max-height: 82vh; overflow-y: auto;
    background: var(--card); border-radius: 24px; padding: 12px 12px 14px;
    box-shadow: 0 24px 60px rgba(8,14,26,.35);
    opacity: 0; pointer-events: none; transition: all .24s cubic-bezier(.2,.9,.3,1.05);
  }
  #act-sheet.open { opacity: 1; pointer-events: auto; transform: translate(-50%, 0); }
  #act-sheet .grab { width: 44px; height: 5px; border-radius: 99px; background: var(--border); margin: 2px auto 10px; }
  .act-head { padding: 4px 12px 12px; border-bottom: 1px solid var(--border-soft); margin-bottom: 6px; }
  .act-name { font-size: 15.5px; font-weight: 700; color: var(--text-strong); word-break: break-all; }
  .act-sub { font-size: 12.5px; color: var(--faint); margin-top: 3px; }
  .act-item {
    display: flex; align-items: center; gap: 14px; width: 100%;
    border: 0; background: transparent; cursor: pointer; text-align: left;
    padding: 13px 12px; border-radius: 14px; font-size: 15px; color: var(--text);
  }
  .act-item:hover { background: var(--mini-hover-bg); }
  .act-item .ai { width: 24px; text-align: center; font-size: 17px; flex-shrink: 0; }
  .act-item.danger { color: #dc2626; }
  #batch-bar {
    position: fixed; left: 50%; transform: translate(-50%, 24px); z-index: 66;
    bottom: calc(86px + env(safe-area-inset-bottom));
    width: min(560px, calc(100vw - 20px));
    background: var(--card); border: 1px solid var(--border); border-radius: 20px; padding: 10px 12px;
    box-shadow: 0 20px 50px rgba(8,14,26,.35);
    opacity: 0; pointer-events: none; transition: all .24s;
  }
  #batch-bar.open { opacity: 1; pointer-events: auto; transform: translate(-50%, 0); }
  .batch-top { display: flex; align-items: center; gap: 10px; padding: 2px 4px 9px; }
  .batch-top b { font-size: 14.5px; color: var(--text-strong); }
  .batch-top button { border: 0; background: transparent; color: var(--accent-text); font-size: 13.5px; cursor: pointer; padding: 4px 2px; }
  .batch-top .spacer { flex: 1; }
  .batch-ops { display: flex; gap: 7px; }
  .batch-ops button {
    flex: 1; border: 1px solid var(--border-soft); background: var(--mini-bg); color: var(--text-soft);
    border-radius: 12px; padding: 9px 0; font-size: 13px; cursor: pointer; white-space: nowrap;
  }
  .batch-ops button.danger { color: #dc2626; }
  .mini {
    flex: 1; border: 1px solid var(--border-soft); background: var(--mini-bg); border-radius: 9px; padding: 6px 0;
    font-size: 12px; cursor: pointer; color: var(--text-soft); text-align: center; text-decoration: none;
    transition: all .14s;
  }
  .mini:hover { border-color: var(--accent-border); color: var(--accent-text); background: var(--mini-hover-bg); }
  .mini.del { color: #e05252; }
  .mini.del:hover { border-color: #fca5a5; color: #dc2626; background: #fef2f2; }
  .rows { display: flex; flex-direction: column; gap: 9px; margin-top: 13px; }
  .row {
    display: flex; align-items: center; gap: 13px; background: var(--card); border-radius: 16px;
    padding: 13px 16px; box-shadow: 0 3px 14px var(--shadow-card);
  }
  .row .ico {
    font-size: 23px; flex-shrink: 0; width: 46px; height: 46px; border-radius: 13px;
    background: var(--noimg-bg);
    display: flex; align-items: center; justify-content: center;
  }
  .row .meta { flex: 1; min-width: 0; }
  .row .name { font-size: 14px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: var(--text); }
  .row .sub { font-size: 12px; color: var(--faint2); margin-top: 3px; }
  .row .mini { flex: none; padding: 7px 16px; border-radius: 999px; }
  .empty { text-align: center; color: var(--faint2); padding: 52px 0; font-size: 14px; line-height: 2; }
  .empty .big { font-size: 44px; }
  .repo-tag { display:inline-block; font-size:10.5px; line-height:1.5; padding:0 6px; border-radius:99px; margin-left:5px; vertical-align:1px; border:1px solid var(--border); color:var(--muted); background:var(--mini-bg); }
  .repo-tag.blomp { color:var(--accent-text); border-color:var(--accent-border); }
  .repo-tag.enc { color:#b45309; border-color:#fcd34d; background:#fffbeb; }
  .repo-chips { display:flex; gap:7px; flex-wrap:wrap; margin:0 0 12px; }
  .repo-chips button { border:1px solid var(--border); background:var(--card-soft); border-radius:999px; padding:6px 14px; font-size:12.5px; cursor:pointer; color:var(--text-soft); line-height:1.6; }
  .repo-chips button.on { background:var(--grad-tab); color:#fff; border-color:transparent; font-weight:600; }
  .pos-repo { padding:4px 6px 10px; border-bottom:1px solid var(--border-soft); margin-bottom:8px; line-height:1.75; }
  .pos-repo .pr-title { font-size:12.5px; color:var(--faint); margin-bottom:6px; }
  .pos-repo .seg { display:flex; gap:7px; }
  .pos-repo .seg button { flex:1; border:1px solid var(--border); background:var(--mini-bg); border-radius:12px; padding:9px 4px; font-size:13px; cursor:pointer; color:var(--text-soft); line-height:1.5; }
  .pos-repo .seg button small { display:block; font-size:11px; color:var(--faint); }
  .pos-repo .seg button.on { border-color:var(--accent-text); color:var(--accent-text); font-weight:600; }
  .pos-repo .seg button:disabled { opacity:.45; cursor:not-allowed; }
  .pos-enc { display:flex; align-items:center; gap:9px; margin-top:10px; font-size:13.5px; color:var(--text-soft); cursor:pointer; }
  .pos-enc small { display:block; color:var(--faint); font-size:11.5px; line-height:1.6; }
  #pos-enc-pw { width:100%; margin-top:8px; border:1.5px solid var(--border); border-radius:12px; padding:10px 14px; font-size:13.5px; outline:none; background:var(--input-bg); color:var(--text); display:none; }
  .st-form input { width:100%; box-sizing:border-box; margin-top:8px; border:1.5px solid var(--border); border-radius:12px; padding:10px 14px; font-size:13.5px; outline:none; background:var(--input-bg); color:var(--text); line-height:1.6; }
  .st-form label { display:block; font-size:12px; color:var(--faint); margin-top:12px; }
  .st-status { font-size:12.5px; line-height:1.75; margin-top:10px; color:var(--muted); }
  .st-status.err { color:#dc2626; } .st-status.ok { color:#059669; }
  details.settings { margin-top: 36px; background: var(--card-soft); border-radius: 16px; padding: 16px 20px; box-shadow: 0 3px 14px var(--shadow-card); }
  details.settings summary { cursor: pointer; font-size: 14px; font-weight: 600; color: var(--text-soft); }
  .pwform { display: flex; gap: 9px; flex-wrap: wrap; margin-top: 15px; }
  .pwform input {
    flex: 1; min-width: 140px; border: 1.5px solid var(--border); border-radius: 12px;
    padding: 10px 14px; font-size: 13.5px; outline: none; background: var(--input-bg);
    transition: border-color .15s, box-shadow .15s;
  }
  .pwform input:focus { border-color: var(--accent-border); background: var(--card); box-shadow: 0 0 0 4px var(--focus-ring); }
  .pwform button {
    background: var(--grad-tab); color: #fff; border: 0; border-radius: 12px;
    padding: 10px 20px; font-size: 13.5px; font-weight: 600; cursor: pointer;
    box-shadow: 0 7px 18px var(--shadow-accent);
  }
  footer { text-align: center; color: var(--faint2); font-size: 12px; margin-top: 28px; line-height: 1.9; }
  #toast {
    position: fixed; left: 50%; bottom: 30px; transform: translateX(-50%) translateY(16px);
    background: rgba(15,23,42,.92); color: #fff; padding: 11px 20px; border-radius: 999px;
    font-size: 13.5px; opacity: 0; pointer-events: none; transition: all .25s;
    max-width: 90vw; text-align: center; z-index: 95; box-shadow: 0 12px 30px rgba(15,23,42,.35);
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

  /* ===== MEGA 式结构：底部胶囊导航 / FAB / 主页 / 菜单 ===== */
  .wrap { padding-bottom: 136px; }
  .view { display: none; }
  .view.on { display: block; animation: fadein .22s ease; }
  @keyframes fadein { from { opacity: 0; transform: translateY(5px); } to { opacity: 1; transform: none; } }
  .bottom-nav {
    position: fixed; left: 50%; transform: translateX(-50%);
    bottom: calc(14px + env(safe-area-inset-bottom)); z-index: 60;
    width: min(520px, calc(100vw - 24px)); box-sizing: border-box;
    display: flex; gap: 4px; padding: 6px;
    background: var(--card-soft); backdrop-filter: blur(18px) saturate(1.5);
    -webkit-backdrop-filter: blur(18px) saturate(1.5);
    border: 1px solid var(--border); border-radius: 999px;
    box-shadow: 0 16px 40px var(--shadow-card-hover), 0 4px 14px var(--shadow-card);
  }
  .nav-item {
    flex: 1 1 0; min-width: 0;
    border: 0; background: transparent; cursor: pointer; color: var(--muted);
    display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 2px;
    padding: 7px 0 6px; border-radius: 999px; font-size: 11.5px; line-height: 1.25;
    white-space: nowrap;
    transition: all .16s;
  }
  .nav-item .ni { font-size: 18px; line-height: 1.15; filter: grayscale(.35); opacity: .8; }
  .nav-item.on { background: var(--grad-tab); color: #fff; font-weight: 600; box-shadow: 0 6px 16px var(--shadow-accent); }
  .nav-item.on .ni { filter: none; opacity: 1; }
  #fab {
    position: fixed; right: 18px; bottom: calc(104px + env(safe-area-inset-bottom)); z-index: 61;
    width: 56px; height: 56px; border-radius: 50%; border: 0; cursor: pointer;
    background: var(--grad-btn); color: #fff; font-size: 30px; font-weight: 300; line-height: 1;
    box-shadow: 0 14px 32px var(--shadow-accent);
    transition: transform .18s;
  }
  #fab:active { transform: scale(.94); }
  #fab.open { transform: rotate(45deg); }
  #sheet-mask {
    position: fixed; inset: 0; background: rgba(8,14,26,.45); z-index: 62;
    opacity: 0; pointer-events: none; transition: opacity .22s;
  }
  #sheet-mask.open { opacity: 1; pointer-events: auto; }
  #sheet {
    position: fixed; left: 50%; transform: translate(-50%, 24px); z-index: 63;
    bottom: calc(16px + env(safe-area-inset-bottom));
    width: min(440px, calc(100vw - 28px));
    background: var(--card); border-radius: 24px; padding: 12px 12px 14px;
    box-shadow: 0 24px 60px rgba(8,14,26,.35);
    opacity: 0; pointer-events: none; transition: all .24s cubic-bezier(.2,.9,.3,1.05);
  }
  #sheet.open { opacity: 1; pointer-events: auto; transform: translate(-50%, 0); }
  #sheet .grab { width: 44px; height: 5px; border-radius: 99px; background: var(--border); margin: 2px auto 10px; }
  .sheet-item {
    display: flex; align-items: center; gap: 14px; width: 100%;
    border: 0; background: transparent; cursor: pointer; text-align: left;
    padding: 14px 12px; border-radius: 16px; font-size: 15px; color: var(--text);
    transition: background .14s;
  }
  .sheet-item:hover { background: var(--mini-hover-bg); }
  .sheet-item .si {
    width: 44px; height: 44px; border-radius: 50%; flex-shrink: 0;
    background: var(--noimg-bg); display: flex; align-items: center; justify-content: center; font-size: 20px;
  }
  .sheet-item small { display: block; color: var(--faint); font-size: 12px; margin-top: 2px; }
  .greet {
    position: relative; overflow: hidden;
    background: var(--grad-stats); color: #fff; border-radius: 22px;
    padding: 22px; margin-bottom: 14px; box-shadow: 0 16px 36px var(--shadow-accent);
  }
  .greet::before, .greet::after { content: ""; position: absolute; border-radius: 50%; background: rgba(255,255,255,.14); }
  .greet::before { width: 220px; height: 220px; right: -70px; top: -120px; }
  .greet::after { width: 130px; height: 130px; right: 100px; bottom: -95px; background: rgba(255,255,255,.10); }
  .greet > * { position: relative; z-index: 1; }
  .greet-top { display: flex; align-items: center; gap: 14px; }
  .avatar {
    width: 52px; height: 52px; border-radius: 50%; flex-shrink: 0;
    background: rgba(255,255,255,.92); color: var(--accent-text);
    display: flex; align-items: center; justify-content: center;
    font-size: 24px; font-weight: 700; box-shadow: 0 6px 16px rgba(0,0,0,.18);
  }
  .greet h2 { font-size: 20px; font-weight: 700; letter-spacing: .4px; }
  .greet .plan { font-size: 12px; opacity: .88; margin-top: 2px; letter-spacing: 1px; }
  .greet .usage { font-size: 13px; opacity: .95; margin: 16px 0 8px; }
  .usage-bar { height: 7px; border-radius: 99px; background: rgba(255,255,255,.28); overflow: hidden; }
  .usage-fill { height: 100%; border-radius: 99px; background: #fff; width: 0%; transition: width .5s; }
  .sortbar { display:flex; gap:7px; align-items:center; margin:14px 2px 4px; flex-wrap:wrap; }
  .sortbar .sb-label { font-size:13px; color:var(--muted); }
  .sortbar button { border:1px solid var(--border-soft); background:var(--card); color:var(--text); border-radius:999px; padding:6px 12px; font-size:13px; cursor:pointer; box-shadow:0 2px 8px var(--shadow-card); }
  .sortbar button.on { background:var(--accent-text); color:#fff; border-color:transparent; font-weight:600; }
  .sortbar .spacer { flex:1; }
  .breakdown { margin-top:12px; }
  .bd-bar { display:flex; height:10px; border-radius:999px; overflow:hidden; background:rgba(255,255,255,.25); }
  .bd-bar span { display:block; height:100%; }
  .bd-legend { display:flex; flex-wrap:wrap; gap:6px 14px; margin-top:8px; font-size:12.5px; opacity:.92; }
  .bd-legend i { display:inline-block; width:9px; height:9px; border-radius:3px; margin-right:5px; }
  .detail-grid { padding:6px 20px 20px; display:grid; gap:0; }
  .detail-grid .dr { display:flex; justify-content:space-between; gap:18px; padding:10px 0; border-bottom:1px solid var(--border-soft); font-size:14px; }
  .detail-grid .dr b { color:var(--muted); font-weight:500; flex-shrink:0; }
  .detail-grid .dr span { text-align:right; word-break:break-all; }
  .empty { line-height:1.8; }
  .row, .tile, .folder-card { transition:transform .15s ease, box-shadow .15s ease; }
  .sec-title { font-size: 16px; letter-spacing:.2px; font-weight: 700; color: var(--text-strong); margin: 22px 2px 12px; display: flex; align-items: baseline; gap: 8px; }
  .sec-title .more { margin-left: auto; font-size: 12.5px; color: var(--accent-text); cursor: pointer; font-weight: 500; }
  .quick { display: flex; gap: 8px; justify-content: space-between; padding: 4px 2px 2px; }
  .hidden-file { position: fixed; left: 0; bottom: 0; width: 1px; height: 1px; opacity: 0.01; z-index: -1; }
  .quick button, .quick label {
    flex: 1; border: 0; background: transparent; cursor: pointer;
    display: flex; flex-direction: column; align-items: center; gap: 8px;
    font-size: 12.5px; color: var(--text-soft);
  }
  .quick .qi {
    width: 58px; height: 58px; border-radius: 50%;
    background: var(--card); border: 1px solid var(--border-soft);
    box-shadow: 0 5px 16px var(--shadow-card);
    display: flex; align-items: center; justify-content: center; font-size: 25px;
    transition: transform .15s, box-shadow .15s;
  }
  .quick button:hover .qi, .quick label:hover .qi { transform: translateY(-2px); box-shadow: 0 10px 22px var(--shadow-card-hover); }
  .recent-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 9px; }
  @media (min-width: 700px) { .recent-grid { grid-template-columns: repeat(6, 1fr); } }
  .star {
    position: absolute; top: 6px; right: 6px; z-index: 2;
    width: 32px; height: 32px; border-radius: 50%; border: 0; cursor: pointer;
    background: rgba(10,18,32,.42); color: rgba(255,255,255,.85); font-size: 16px; line-height: 1;
    display: flex; align-items: center; justify-content: center;
    backdrop-filter: blur(4px); transition: all .14s;
  }
  .star.on { color: #fbbf24; background: rgba(10,18,32,.55); }
  .star:active { transform: scale(1.18); }
  .mini.starbtn.on { color: #d97706; border-color: #fcd34d; background: #fffbeb; }
  .cat-row { display: flex; gap: 8px; justify-content: space-between; padding: 14px 2px 2px; }
  .cat-row button { flex: 1; border: 0; background: transparent; cursor: pointer; display: flex; flex-direction: column; align-items: center; gap: 7px; font-size: 12.5px; color: var(--text-soft); }
  .cat-row .qi { width: 56px; height: 56px; border-radius: 18px; background: var(--card); border: 1px solid var(--border-soft); box-shadow: 0 5px 16px var(--shadow-card); display: flex; align-items: center; justify-content: center; font-size: 25px; }
  .cat-row small { color: var(--faint); font-size: 11px; margin-top: -4px; }
  .tag-chips { display: flex; flex-wrap: wrap; gap: 8px; padding: 2px; }
  .tag-chip { border: 1px solid var(--border-soft); background: var(--card); color: var(--text-soft); border-radius: 999px; padding: 7px 13px; font-size: 13px; cursor: pointer; box-shadow: 0 3px 10px var(--shadow-card); }
  .tag-chip b { color: var(--accent-text); font-weight: 600; }
  .dup-group { background: var(--card); border-radius: 16px; box-shadow: 0 4px 18px var(--shadow-card); padding: 13px 15px; margin-bottom: 12px; }
  .dup-head { font-size: 13.5px; font-weight: 700; color: var(--text-strong); margin-bottom: 8px; }
  .dup-head small { color: var(--faint); font-weight: 400; }
  .dup-row { display: flex; align-items: center; gap: 10px; padding: 8px 0; border-top: 1px solid var(--border-soft); font-size: 13.5px; }
  .dup-row input { width: 19px; height: 19px; flex-shrink: 0; }
  .dup-row .dn { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .dup-row .ds { display: block; color: var(--faint); font-size: 12px; margin-top: 2px; }
  .keep-badge { color: #fff; background: #16a34a; border-radius: 999px; padding: 2px 9px; font-size: 11.5px; flex-shrink: 0; }
  .menu-card { background: var(--card); border-radius: 20px; box-shadow: 0 4px 18px var(--shadow-card); overflow: hidden; margin-bottom: 14px; }
  .menu-row {
    display: flex; align-items: center; gap: 14px; width: 100%;
    padding: 16px 18px; border: 0; background: transparent; text-align: left;
    font-size: 15px; color: var(--text); cursor: pointer;
  }
  .menu-row + .menu-row, .menu-row + .menu-sub, .menu-sub + .menu-row { border-top: 1px solid var(--border-soft); }
  button.menu-row:hover { background: var(--mini-hover-bg); }
  .menu-row .mi { font-size: 20px; width: 30px; text-align: center; flex-shrink: 0; }
  .menu-row .mt { flex: 1; min-width: 0; }
  .menu-row .mt small { display: block; color: var(--faint); font-size: 12.5px; margin-top: 2px; }
  .menu-row .chev { color: var(--faint2); font-size: 18px; }
  .menu-sub { padding: 4px 18px 18px 62px; }
  .theme-list { display: flex; flex-direction: column; gap: 4px; padding: 6px 12px 12px; }
  .theme-opt {
    display: flex; align-items: center; gap: 12px; border: 0; background: transparent; cursor: pointer;
    padding: 10px 10px; border-radius: 14px; font-size: 14.5px; color: var(--text); text-align: left;
  }
  .theme-opt:hover { background: var(--mini-hover-bg); }
  .theme-opt .sw { width: 30px; height: 30px; border-radius: 50%; flex-shrink: 0; box-shadow: 0 3px 9px rgba(15,23,42,.25); }
  .theme-opt .chk { margin-left: auto; color: var(--accent-text); font-weight: 700; opacity: 0; }
  .theme-opt.on .chk { opacity: 1; }
  .menu-row.danger { color: #dc2626; }
  .switch { position: relative; width: 52px; height: 31px; flex-shrink: 0; cursor: pointer; }
  .switch input { display: none; }
  .switch .track {
    position: absolute; inset: 0; border-radius: 999px; background: var(--border);
    transition: background .2s;
  }
  .switch .track::after {
    content: ""; position: absolute; top: 2.5px; left: 3px; width: 26px; height: 26px;
    border-radius: 50%; background: #fff; box-shadow: 0 2px 7px rgba(15,23,42,.3);
    transition: transform .2s;
  }
  .switch input:checked + .track { background: var(--grad-tab); }
  .switch input:checked + .track::after { transform: translateX(20px); }
  .menu-note { padding: 12px 18px 16px 62px; color: var(--muted); font-size: 12.5px; line-height: 1.75; }
  /* 可折叠卡片 */
  .fold-head { cursor: pointer; -webkit-tap-highlight-color: transparent; }
  .fold-head .fold-chev { margin-left: auto; color: var(--faint2); font-size: 15px; transition: transform .25s; flex-shrink: 0; padding-left: 8px; }
  .fold-open > .fold-head .fold-chev, .fold-open > .sec-title .fold-chev { transform: rotate(180deg); }
  .fold-body { display: grid; grid-template-rows: 0fr; transition: grid-template-rows .3s ease; }
  .fold-open > .fold-body { grid-template-rows: 1fr; }
  .fold-body > .fold-inner { overflow: hidden; min-height: 0; }
  .fold-sec > .sec-title { cursor: pointer; -webkit-tap-highlight-color: transparent; }
  .fold-sec .fold-chev { color: var(--faint2); font-size: 13px; transition: transform .25s; }
  .trash-note { color: var(--muted); font-size: 13px; line-height: 1.8; margin: 2px 2px 14px; }
  .page-title { font-size: 21px; font-weight: 700; color: var(--text-strong); margin: 2px 2px 14px; display: flex; align-items: center; gap: 10px; }
  .back-btn {
    border: 1px solid var(--border); background: var(--card-soft); color: var(--text-soft);
    width: 36px; height: 36px; border-radius: 50%; cursor: pointer; font-size: 17px; flex-shrink: 0;
  }

  /* 联系人 / 密码保管器 */
  .tool-bar { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
  .tool-btn { border: 0; border-radius: 999px; padding: 9px 16px; font-size: 13.5px; cursor: pointer;
    background: var(--card); color: var(--text); box-shadow: 0 3px 12px var(--shadow-card); }
  .tool-btn.primary { background: var(--grad-tab); color: #fff; font-weight: 600; }
  .search-in { width: 100%; border: 1px solid var(--border); background: var(--card); color: var(--text);
    border-radius: 14px; padding: 12px 14px; font-size: 15px; margin-bottom: 12px; box-sizing: border-box; }
  .info-card { background: var(--card); border-radius: 16px; padding: 14px 16px; margin-bottom: 12px;
    box-shadow: 0 3px 14px var(--shadow-card); font-size: 13px; line-height: 1.8; color: var(--muted); }
  .info-card b { color: var(--text); }
  .item-card { background: var(--card); border-radius: 16px; padding: 14px 16px; margin-bottom: 10px;
    box-shadow: 0 3px 14px var(--shadow-card); }
  .item-card .it-name { font-size: 16px; font-weight: 600; color: var(--text-strong); margin-bottom: 3px; }
  .item-card .it-sub { font-size: 13.5px; color: var(--muted); line-height: 1.7; word-break: break-all; }
  .item-card .it-sub a { color: var(--accent-text); text-decoration: none; }
  .item-acts { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; }
  .mini-btn { border: 1px solid var(--border); background: var(--card-soft); color: var(--text-soft);
    border-radius: 999px; padding: 6px 13px; font-size: 12.5px; cursor: pointer; }
  .mini-btn.danger { color: #dc2626; }
  .edit-panel { background: var(--card); border-radius: 16px; padding: 16px; margin-bottom: 12px;
    box-shadow: 0 3px 14px var(--shadow-card); display: none; }
  .edit-panel.open { display: block; }
  .edit-panel input, .edit-panel textarea { width: 100%; border: 1px solid var(--border); background: var(--card-soft);
    color: var(--text); border-radius: 12px; padding: 11px 13px; font-size: 15px; margin-bottom: 10px; box-sizing: border-box; }
  .edit-panel .ep-title { font-size: 15px; font-weight: 600; color: var(--text-strong); margin-bottom: 12px; }
  .warn-card { background: #fff7ed; border: 1px solid #fed7aa; color: #9a3412; border-radius: 16px;
    padding: 14px 16px; margin-bottom: 12px; font-size: 13px; line-height: 1.8; }
  /* 文件夹卡片 / 文件夹内标题栏 / 选择存储位置面板 */
  .folder-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 13px; margin-bottom: 16px; }
  @media (max-width: 560px) { .folder-grid { grid-template-columns: repeat(2, 1fr); gap: 9px; } }
  .folder-card {
    position: relative; background: var(--card); border-radius: 16px; padding: 16px 14px 13px;
    box-shadow: 0 3px 14px var(--shadow-card); cursor: pointer; transition: transform .16s, box-shadow .16s;
  }
  .folder-card:hover { transform: translateY(-2px); box-shadow: 0 10px 26px var(--shadow-card-hover); }
  .folder-card .fico { font-size: 34px; line-height: 1.1; }
  .folder-card .fname { font-size: 14.5px; font-weight: 600; color: var(--text-strong); margin-top: 8px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .folder-card .fsub { font-size: 12px; color: var(--faint2); margin-top: 3px; }
  .folder-card .fmore {
    position: absolute; top: 8px; right: 8px; width: 32px; height: 32px; border: 0; border-radius: 50%;
    background: transparent; color: var(--muted); font-size: 18px; cursor: pointer;
  }
  .folder-card .fmore:hover { background: var(--mini-hover-bg); }
  .folder-empty { color: var(--faint2); font-size: 13.5px; padding: 4px 2px 16px; }
  #folder-bar { display: flex; align-items: center; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }
  .folder-bar-name { font-size: 19px; font-weight: 700; color: var(--text-strong); margin-right: auto; }
  #folder-bar .mini { flex: none; padding: 7px 14px; border-radius: 999px; }
  #pos-mask {
    position: fixed; inset: 0; background: rgba(8,14,26,.5); z-index: 64;
    opacity: 0; pointer-events: none; transition: opacity .22s;
  }
  #pos-mask.open { opacity: 1; pointer-events: auto; }
  #pos-sheet {
    position: fixed; left: 50%; transform: translate(-50%, 24px); z-index: 65;
    bottom: calc(16px + env(safe-area-inset-bottom));
    width: min(460px, calc(100vw - 28px)); max-height: 76vh; display: flex; flex-direction: column;
    background: var(--card); border-radius: 24px; padding: 18px 14px 14px;
    box-shadow: 0 24px 60px rgba(8,14,26,.4);
    opacity: 0; pointer-events: none; transition: all .24s cubic-bezier(.2,.9,.3,1.05);
  }
  #pos-sheet.open { opacity: 1; pointer-events: auto; transform: translate(-50%, 0); }
  .pos-head { display: flex; align-items: center; justify-content: space-between; padding: 0 6px; }
  .pos-head span { font-size: 17px; font-weight: 700; color: var(--text-strong); }
  #pos-cancel { border: 0; background: var(--mini-bg); color: var(--text-soft); border-radius: 999px; padding: 7px 16px; font-size: 13.5px; cursor: pointer; }
  .pos-sub { color: var(--faint); font-size: 12.5px; padding: 6px 6px 10px; }
  #pos-list { overflow-y: auto; }
  .pos-item {
    display: flex; align-items: center; gap: 13px; width: 100%; border: 0; background: transparent;
    cursor: pointer; text-align: left; padding: 13px 10px; border-radius: 16px; font-size: 15px; color: var(--text);
  }
  .pos-item:hover { background: var(--mini-hover-bg); }
  .pos-item .si { width: 44px; height: 44px; border-radius: 50%; flex-shrink: 0; background: var(--noimg-bg); display: flex; align-items: center; justify-content: center; font-size: 20px; }
  .pos-item small { display: block; color: var(--faint); font-size: 12px; margin-top: 2px; }
  .pos-item .pos-check { margin-left: auto; color: var(--accent-text); font-weight: 700; font-size: 18px; opacity: 0; }
  .pos-item.sel { background: var(--mini-hover-bg); }
  .pos-item.sel .pos-check { opacity: 1; }
  .pos-foot { display: flex; gap: 10px; padding-top: 12px; }
  .pos-foot .ghost { flex: none; }
  #pos-ok {
    flex: 1; border: 0; border-radius: 999px; padding: 12px; font-size: 15px; font-weight: 600;
    color: #fff; background: var(--grad-btn); cursor: pointer; box-shadow: 0 8px 20px var(--shadow-accent);
  }

  /* 通用底部抽屉（文件夹密码 / 失败汇总 / ZIP 预览与进度） */
  #gen-mask { position:fixed; inset:0; background:rgba(8,14,26,.5); z-index:74; opacity:0; pointer-events:none; transition:opacity .22s; }
  #gen-mask.open { opacity:1; pointer-events:auto; }
  #gen-sheet { position:fixed; left:50%; transform:translate(-50%,24px); z-index:75;
    bottom:calc(16px + env(safe-area-inset-bottom)); width:min(480px,calc(100vw - 28px));
    max-height:84vh; display:flex; flex-direction:column; background:var(--card); border-radius:24px;
    padding:12px 18px 16px; box-shadow:0 24px 60px rgba(8,14,26,.4);
    opacity:0; pointer-events:none; transition:all .24s cubic-bezier(.2,.9,.3,1.05); }
  #gen-sheet.open { opacity:1; pointer-events:auto; transform:translate(-50%,0); }
  #gen-sheet .grab { width:44px; height:5px; border-radius:99px; background:var(--border); margin:2px auto 10px; flex-shrink:0; }
  .gen-head { display:flex; align-items:center; gap:10px; }
  .gen-head span { font-size:17px; font-weight:700; color:var(--text-strong); flex:1; min-width:0; word-break:break-all; }
  #gen-x { border:0; background:var(--mini-bg); color:var(--text-soft); width:34px; height:34px; border-radius:50%; font-size:15px; cursor:pointer; flex-shrink:0; }
  #gen-sub { color:var(--faint); font-size:12.5px; line-height:1.7; padding:6px 0 4px; }
  #gen-body { overflow-y:auto; padding:6px 0 2px; }
  #gen-err { display:none; color:#dc2626; background:#fef2f2; border:1px solid #fecaca; border-radius:12px;
    padding:10px 12px; font-size:13px; line-height:1.6; margin-top:10px; }
  #gen-err.show { display:block; }
  #gen-acts { display:flex; gap:10px; padding-top:14px; flex-shrink:0; }
  #gen-acts button { flex:1; border:1px solid var(--border-soft); background:var(--mini-bg); color:var(--text-soft);
    border-radius:999px; padding:12px; font-size:15px; cursor:pointer; }
  #gen-acts button.primary { border:0; color:#fff; background:var(--grad-btn); font-weight:600; box-shadow:0 8px 20px var(--shadow-accent); }
  #gen-acts button.danger { color:#dc2626; }
  #gen-acts button:disabled { opacity:.55; cursor:default; }
  .gen-field { margin-bottom:12px; }
  .gen-field label { display:block; font-size:13px; color:var(--muted); margin-bottom:6px; }
  .gen-field input { width:100%; box-sizing:border-box; border:1.5px solid var(--border); border-radius:12px;
    padding:12px 14px; font-size:16px; outline:none; background:var(--input-bg); color:var(--text); }
  .gen-field input:focus { border-color:var(--accent-border); background:var(--card); box-shadow:0 0 0 4px var(--focus-ring); }
  .gen-note { color:var(--faint); font-size:12.5px; line-height:1.75; }
  .gen-list { max-height:38vh; overflow-y:auto; border:1px solid var(--border-soft); border-radius:14px; padding:4px 12px; }
  .gen-row { display:flex; justify-content:space-between; gap:12px; padding:8px 0; border-bottom:1px solid var(--border-soft); font-size:13.5px; }
  .gen-row:last-child { border-bottom:0; }
  .gen-row .gn { flex:1; min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .gen-row .gs { flex-shrink:0; color:var(--faint); }
  .gen-row .ge { display:block; color:#dc2626; font-size:12px; margin-top:2px; white-space:normal; }
  .prog-track { height:10px; border-radius:99px; background:var(--mini-bg); overflow:hidden; margin:14px 0 10px; }
  .prog-fill { height:100%; width:38%; border-radius:99px; background:var(--grad-btn); animation:prog-slide 1.15s ease-in-out infinite alternate; }
  @keyframes prog-slide { from { margin-left:0; } to { margin-left:62%; } }
  .prog-text { font-size:13.5px; color:var(--muted); line-height:1.8; text-align:center; }
  /* 列表五态：加载中 / 空 / 无结果 / 出错 / 有内容 */
  .list-state { text-align:center; color:var(--faint2); padding:44px 18px; font-size:14px; line-height:1.8; }
  .list-state .big { font-size:42px; line-height:1.3; }
  .list-state .st-title { font-weight:600; color:var(--text-soft); font-size:15px; }
  .list-state .st-sub { font-size:13px; margin-top:2px; }
  .list-state .tool-btn { margin-top:14px; }
  .skel { padding:6px 0 14px; }
  .skel-row { height:64px; border-radius:16px; margin-bottom:10px;
    background:linear-gradient(100deg,var(--mini-bg) 40%,var(--card-soft) 50%,var(--mini-bg) 60%);
    background-size:220% 100%; animation:skel-move 1.25s ease-in-out infinite; }
  @keyframes skel-move { from { background-position:120% 0; } to { background-position:-120% 0; } }
  .spin { display:inline-block; width:26px; height:26px; border-radius:50%; border:3px solid var(--border);
    border-top-color:var(--accent-text); animation:spin-rot .8s linear infinite; }
  @keyframes spin-rot { to { transform:rotate(360deg); } }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <span class="brand"><svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.5 19a4.5 4.5 0 0 0 .42-8.98 6 6 0 0 0-11.7 1.62A4 4 0 0 0 7 19h10.5z" fill="rgba(255,255,255,.18)"/><path d="M12 12v6"/><path d="m9.5 14.5 2.5-2.5 2.5 2.5"/></svg></span><div><h1>我的云盘</h1><div class="tagline">私人云盘 · 随手备份，随处查看</div></div>
    <span class="spacer"></span>
    ${THEME_DOTS}
  </header>
  <div id="banner">${esc(banner)}</div>
  <div id="uploads"></div>

  <!-- 主页 -->
  <section class="view on" id="view-home">
    <div class="greet">
      <div class="greet-top">
        <div class="avatar">E</div>
        <div><h2>你好，Ethan</h2><div class="plan">私人云盘 · 仅本人可见</div></div>
      </div>
      <div class="usage" id="greet-usage">正在统计…</div>
      <div class="usage-bar"><div class="usage-fill" id="greet-bar"></div></div>
      <div class="breakdown" id="home-breakdown"></div>
    </div>
    <div class="quick">
      <label for="in-photo"><span class="qi">🖼️</span>上传照片</label>
      <label for="in-camera"><span class="qi">📷</span>拍照上传</label>
      <label for="in-file"><span class="qi">📁</span>上传文件</label>
      <button type="button" data-goto="media"><span class="qi">🎞️</span>查看媒体</button>
    </div>
    <div class="cat-row">
      <button type="button" data-cat="image"><span class="qi">🖼️</span>图片<small id="cat-image-n">-</small></button>
      <button type="button" data-cat="video"><span class="qi">🎬</span>视频<small id="cat-video-n">-</small></button>
      <button type="button" data-cat="audio"><span class="qi">🎵</span>音乐<small id="cat-audio-n">-</small></button>
      <button type="button" data-cat="doc"><span class="qi">📄</span>文档<small id="cat-doc-n">-</small></button>
      <button type="button" data-cat="other"><span class="qi">📦</span>其他<small id="cat-other-n">-</small></button>
    </div>
    <div class="fold-sec" data-fold="home-tags" data-fold-default="open">
      <div class="sec-title">🏷️ 标签<span class="fold-chev">▾</span></div>
      <div id="home-tags" class="tag-chips"></div>
    </div>
    <div class="fold-sec" data-fold="home-fav" data-fold-default="open">
      <div class="sec-title">⭐ 收藏<span class="fold-chev">▾</span><span class="more" data-goto-fav>查看全部 ›</span></div>
      <div id="home-fav"><div class="list-state" data-state="loading"><div class="spin"></div><div class="st-title">正在加载…</div></div><div class="skel"><div class="skel-row"></div><div class="skel-row"></div><div class="skel-row"></div></div></div>
    </div>
  </section>

  <!-- 云盘 -->
  <section class="view" id="view-drive">
    <div class="stats">
      <div><div class="num" id="st-size">-</div><div class="lab">已用空间</div></div>
      <div><div class="num" id="st-count">-</div><div class="lab">文件总数</div></div>
      <div><div class="num" id="st-media">-</div><div class="lab">图片 / 视频</div></div>
    </div>
    <div id="folder-bar" style="display:none">
      <button type="button" class="back-btn" id="folder-back">‹</button>
      <span class="folder-bar-name" id="folder-bar-name"></span>
      <button type="button" class="mini" id="folder-rename">重命名</button>
      <button type="button" class="mini" id="folder-lock">🔒 密码</button>
      <button type="button" class="mini" id="folder-new2">＋ 新建文件夹</button>
      <button type="button" class="mini" id="folder-newtext">📝 新建文本文档</button>
      <button type="button" class="mini del" id="folder-delete">删除文件夹</button>
    </div>
    <div class="toolbar searchbar"><input id="search" type="search" placeholder="🔍 搜索文件名 / 标签（跨文件夹）…"></div>
    <div class="repo-chips" id="repo-chips">
      <button type="button" data-repo-filter="all" class="on">全部仓库</button>
      <button type="button" data-repo-filter="local">本地</button>
      <button type="button" data-repo-filter="blomp">Blomp</button>
      <button type="button" data-repo-filter="enc">🔐 加密</button>
    </div>
    <div id="folders-sec">
      <div class="sec-title" style="margin-top:4px">📁 文件夹<span class="more" id="folder-new">＋ 新建文件夹</span></div>
      <div id="folders"><div class="list-state" data-state="loading"><div class="spin"></div><div class="st-title">正在加载…</div></div><div class="skel"><div class="skel-row"></div><div class="skel-row"></div><div class="skel-row"></div></div></div>
    </div>
    <div id="drop" style="display:none"></div>
    <div class="sortbar" id="sortbar" style="display:none"></div>
    <div id="list"><div class="list-state" data-state="loading"><div class="spin"></div><div class="st-title">正在加载…</div></div><div class="skel"><div class="skel-row"></div><div class="skel-row"></div><div class="skel-row"></div></div></div>
  </section>

  <!-- 媒体 -->
  <section class="view" id="view-media">
    <div class="page-title">媒体</div>
    <div id="media-list"><div class="list-state" data-state="loading"><div class="spin"></div><div class="st-title">正在加载…</div></div><div class="skel"><div class="skel-row"></div><div class="skel-row"></div><div class="skel-row"></div></div></div>
  </section>

  <!-- 菜单 -->
  <section class="view" id="view-menu">
    <div class="page-title">菜单</div>
    <div class="menu-card" data-fold="menu-nav" data-fold-default="open">
      <div class="menu-row fold-head"><span class="mi">💾</span><span class="mt">存储空间<small id="menu-storage">-</small></span><span class="fold-chev">▾</span></div>
      <button type="button" class="menu-row" data-goto="trash"><span class="mi">🗑️</span><span class="mt">回收站<small id="menu-trash">-</small></span><span class="chev">›</span></button>
      <button type="button" class="menu-row" data-goto="dedupe"><span class="mi">🧹</span><span class="mt">文件去重<small>内容完全相同的文件分组清理，删到回收站</small></span><span class="chev">›</span></button>
      <button type="button" class="menu-row" data-goto="contacts"><span class="mi">📇</span><span class="mt">联系人<small>电话簿备份，导入 .vcf / 手动添加</small></span><span class="chev">›</span></button>
      <button type="button" class="menu-row" data-goto="vault"><span class="mi">🔐</span><span class="mt">密码保管器<small>端到端加密，服务器只存密文</small></span><span class="chev">›</span></button>
    </div>
    <div class="menu-card" data-fold="menu-tools" data-fold-default="closed">
      <div class="menu-row fold-head"><span class="mi">🧰</span><span class="mt">空间工具<small>大文件排行 · 空文件夹清理（上锁文件夹不参与）</small></span><span class="fold-chev">▾</span></div>
      <div id="menu-tools" class="menu-sub" style="padding-left:18px"></div>
    </div>
    <div class="menu-card" data-fold="menu-backup" data-fold-default="closed">
      <div class="menu-row fold-head"><span class="mi">🛟</span><span class="mt">备份与恢复<small>导出加密备份包 · 预览后恢复（不含文件本体）</small></span><span class="fold-chev">▾</span></div>
      <div class="menu-sub">
        <div class="menu-note">备份包含文件清单、文件夹结构、标签收藏、联系人 .vcf 和密码保管器密文，不含大文件本体和任何明文密码。包本身用你设的备份密码加密，下载后请存到坚果云或电脑，不要只留在云盘里。备份密码忘了包就打不开，也不要和登录密码、保管器主密码相同。</div>
        <div class="ep-title">导出加密备份包</div>
        <input id="bk-login-pw" type="password" placeholder="云盘登录密码（确认是你本人）" autocomplete="current-password">
        <input id="bk-pw1" type="password" placeholder="设置备份密码（至少 8 位）" autocomplete="new-password">
        <input id="bk-pw2" type="password" placeholder="再输入一次备份密码" autocomplete="new-password">
        <div class="item-acts"><button type="button" class="tool-btn primary" id="bk-export">导出加密备份包</button></div>
        <div class="ep-title" style="margin-top:16px">恢复备份</div>
        <label class="tool-btn" for="in-backup">选择备份文件 .json</label>
        <input id="in-backup" class="hidden-file" type="file" accept=".json,application/json">
        <div id="bk-file-name" class="menu-note"></div>
        <input id="bk-restore-pw" type="password" placeholder="备份密码" autocomplete="current-password">
        <div class="item-acts"><button type="button" class="tool-btn" id="bk-preview">解密并预览</button></div>
        <div id="bk-preview-box"></div>
        <input id="bk-restore-login-pw" type="password" placeholder="云盘登录密码（确认写入）" autocomplete="current-password" style="display:none">
        <div class="item-acts"><button type="button" class="tool-btn primary" id="bk-restore" style="display:none">确认恢复写入</button></div>
      </div>
    </div>
    <div class="menu-card" data-fold="menu-storage" data-fold-default="closed">
      <div class="menu-row fold-head"><span class="mi">🗄️</span><span class="mt">存储仓库<small id="menu-repo-state">本地仓库 · Blomp 未配置</small></span><span class="fold-chev">▾</span></div>
      <div class="menu-sub st-form">
        <div class="menu-note">文件分两个仓库放：<b>本地</b>是云盘自带空间；<b>Blomp</b> 是外部 40GB 免费空间，适合大视频。Blomp 文件只经本云盘登录后查看/下载，不生成分享链接。密钥加密保存在服务器，页面只显示尾号，不回显全文。</div>
        <label>Endpoint</label><input id="st-endpoint" value="https://storage.blomp.com" autocomplete="off">
        <label>Region</label><input id="st-region" value="us-east-1" autocomplete="off">
        <label>Bucket</label><input id="st-bucket" placeholder="Blomp 控制台里的 Bucket 名称" autocomplete="off">
        <label>Access Key</label><input id="st-access" placeholder="未配置时填写；已配置留空=不改" autocomplete="off">
        <label>Secret Key</label><input id="st-secret" type="password" placeholder="未配置时填写；已配置留空=不改" autocomplete="new-password">
        <div class="item-acts"><button type="button" class="tool-btn" id="st-test">测试连接</button><button type="button" class="tool-btn primary" id="st-save">保存仓库配置</button></div>
        <div class="st-status" id="st-status">正在读取配置…</div>
      </div>
    </div>
    <div class="menu-card" data-fold="menu-theme" data-fold-default="closed">
      <div class="menu-row fold-head"><span class="mi">🎨</span><span class="mt">主题风格<small>点选即切换，自动记住</small></span><span class="fold-chev">▾</span></div>
      <div class="theme-list">
        <button type="button" class="theme-opt" data-theme-set="blue"><span class="sw td-blue"></span>清爽蓝<span class="chk">✓</span></button>
        <button type="button" class="theme-opt" data-theme-set="dark"><span class="sw td-dark"></span>深夜黑<span class="chk">✓</span></button>
        <button type="button" class="theme-opt" data-theme-set="orange"><span class="sw td-orange"></span>暖阳橙<span class="chk">✓</span></button>
        <button type="button" class="theme-opt" data-theme-set="mint"><span class="sw td-mint"></span>薄荷绿<span class="chk">✓</span></button>
      </div>
    </div>
    <div class="menu-card" data-fold="menu-advanced" data-fold-default="closed">
      <div class="menu-row fold-head"><span class="mi">⚙️</span><span class="mt">高级</span><span class="fold-chev">▾</span></div>
      <label class="menu-row" style="cursor:pointer"><span class="mi">🖼️</span><span class="mt">保存图片到照片<small>点「保存到相册」时优先弹出系统面板存入照片</small></span><span class="switch"><input type="checkbox" id="pref-save-photo"><span class="track"></span></span></label>
      <label class="menu-row" style="cursor:pointer"><span class="mi">🎬</span><span class="mt">保存视频到照片<small>点「保存到相册」时优先弹出系统面板存入照片</small></span><span class="switch"><input type="checkbox" id="pref-save-video"><span class="track"></span></span></label>
      <div class="menu-note">说明：网页版没法像 App 那样自动把文件写进相册。打开开关后，点「保存到相册」会弹出手机的系统分享面板，在里面选「存储图像 / 存储视频」就能存进照片；关掉则直接下载到文件。偏好只存在这台设备的浏览器里。</div>
    </div>
    <div class="menu-card" data-fold="menu-account" data-fold-default="closed">
      <div class="menu-row fold-head"><span class="mi">🔒</span><span class="mt">修改登录密码</span><span class="fold-chev">▾</span></div>
      <div class="menu-sub">
        <form class="pwform" method="post" action="/change-password" style="margin-top:0">
          <input type="password" name="old" placeholder="当前密码" autocomplete="current-password" required>
          <input type="password" name="new" placeholder="新密码（至少 6 位）" autocomplete="new-password" required>
          <button type="submit">修改</button>
        </form>
      </div>
      <form method="post" action="/logout" data-fold-keep><button type="submit" class="menu-row danger"><span class="mi">🚪</span><span class="mt">退出登录</span></button></form>
    </div>
  </section>


  <!-- 联系人 -->
  <section class="view" id="view-contacts">
    <div class="page-title"><button type="button" class="back-btn" data-goto="menu">‹</button>📇 联系人</div>
    <div class="info-card"><b>怎么把 iPhone 通讯录导进来：</b><br>
      方法一（推荐）：电脑浏览器打开 iCloud.com → 通讯录 → 全选（Ctrl/Cmd+A）→ 左下角齿轮「导出 vCard」，得到 .vcf 文件后在这里点「导入 .vcf」。<br>
      方法二：iPhone「快捷指令」里建一个获取全部联系人并共享为 vCard 的指令，存到文件后再导入。<br>
      导入后联系人只存在你的云盘里，登录后才能看；点电话号码可直接拨号，也可随时导出 .vcf 恢复到新手机。</div>
    <div class="tool-bar">
      <label class="tool-btn primary" for="in-vcf">📥 导入 .vcf</label>
      <button type="button" class="tool-btn" id="ct-add">＋ 新增联系人</button>
      <a class="tool-btn" href="/contacts/export.vcf" style="text-decoration:none">📤 导出全部 .vcf</a>
    </div>
    <input id="in-vcf" class="hidden-file" type="file" accept=".vcf,text/vcard,text/x-vcard">
    <input class="search-in" id="ct-search" type="search" placeholder="搜索姓名 / 电话 / 邮箱">
    <div class="edit-panel" id="ct-panel">
      <div class="ep-title" id="ct-panel-title">新增联系人</div>
      <input id="ct-name" placeholder="姓名">
      <input id="ct-phones" placeholder="电话（多个用逗号分隔）" inputmode="tel">
      <input id="ct-emails" placeholder="邮箱（多个用逗号分隔）" inputmode="email">
      <input id="ct-org" placeholder="公司 / 单位（可选）">
      <textarea id="ct-note" rows="2" placeholder="备注（可选）"></textarea>
      <div class="item-acts">
        <button type="button" class="tool-btn primary" id="ct-save">保存</button>
        <button type="button" class="tool-btn" id="ct-cancel">取消</button>
      </div>
    </div>
    <div id="ct-list"><div class="list-state" data-state="loading"><div class="spin"></div><div class="st-title">正在加载…</div></div><div class="skel"><div class="skel-row"></div><div class="skel-row"></div><div class="skel-row"></div></div></div>
  </section>

  <!-- 密码保管器 -->
  <section class="view" id="view-vault">
    <div class="page-title"><button type="button" class="back-btn" data-goto="menu">‹</button>🔐 密码保管器</div>
    <div id="vault-body"><div class="info-card">正在加载…</div></div>
  </section>

  <!-- 分类 / 标签列表 -->
  <section class="view" id="view-cat">
    <div class="page-title"><button type="button" class="back-btn" data-goto="home">‹</button><span id="cat-title">分类</span></div>
    <div class="sortbar" id="sortbar-cat"></div>
    <div id="cat-list"><div class="list-state" data-state="loading"><div class="spin"></div><div class="st-title">正在加载…</div></div><div class="skel"><div class="skel-row"></div><div class="skel-row"></div><div class="skel-row"></div></div></div>
  </section>

  <!-- 文件去重 -->
  <section class="view" id="view-dedupe">
    <div class="page-title"><button type="button" class="back-btn" data-goto="menu">‹</button>🧹 文件去重</div>
    <div class="trash-note">扫描全部文件，大小相同且内容哈希完全一致才算重复。每组默认保留一个（在文件夹里的优先，其次已收藏，其次最早上传），其余默认勾选，删除后进回收站还能恢复。上锁文件夹里的文件不参与扫描；单文件超过 100MB 或本次校验总量超过 500MB 的只列「未校验」，不会误判。</div>
    <div class="tool-bar">
      <button type="button" class="tool-btn primary" id="dup-scan">开始扫描</button>
      <button type="button" class="tool-btn" id="dup-del" style="display:none">删除勾选到回收站</button>
    </div>
    <div id="dup-result"><div class="info-card">点「开始扫描」，文件多时稍等一会儿。</div></div>
  </section>

  <!-- 回收站 -->
  <section class="view" id="view-trash">
    <div class="page-title"><button type="button" class="back-btn" data-goto="menu">‹</button>回收站</div>
    <div class="trash-note" id="trash-note">删除的文件先放这里，可以恢复；彻底删除后就找不回来了。回收站里的文件仍占存储空间。</div>
    <div id="trash-list"><div class="list-state" data-state="loading"><div class="spin"></div><div class="st-title">正在加载…</div></div><div class="skel"><div class="skel-row"></div><div class="skel-row"></div><div class="skel-row"></div></div></div>
  </section>

  <footer>私人云盘 · 只有登录后才能查看，没有分享链接<br>免费档每月下载流量约 10GB，超了当月暂停、下月恢复</footer>
</div>

<nav class="bottom-nav">
  <button type="button" class="nav-item on" data-nav="home"><span class="ni">🏠</span>主页</button>
  <button type="button" class="nav-item" data-nav="drive"><span class="ni">☁️</span>云盘</button>
  <button type="button" class="nav-item" data-nav="media"><span class="ni">🖼️</span>媒体</button>
  <button type="button" class="nav-item" data-nav="menu"><span class="ni">☰</span>菜单</button>
</nav>
<button type="button" id="fab" aria-label="上传">+</button>
<div id="sheet-mask"></div>
<div id="sheet">
  <div class="grab"></div>
  <label class="sheet-item" for="in-photo" data-close-sheet="1"><span class="si">🖼️</span><span>从照片中选择<small>图片和视频，可多选</small></span></label>
  <label class="sheet-item" for="in-camera" data-close-sheet="1"><span class="si">📷</span><span>拍照<small>拍完直接上传备份</small></span></label>
  <label class="sheet-item" for="in-file" data-close-sheet="1"><span class="si">📁</span><span>从文件中导入<small>任意文件，可多选</small></span></label>
  <button type="button" class="sheet-item" id="sheet-newtext" style="width:100%;text-align:left;background:none;border:none;cursor:pointer"><span class="si">📝</span><span>新建文本文档<small>建在当前文件夹，可直接编辑</small></span></button>
</div>
<input id="in-photo" class="hidden-file" type="file" accept="image/*,video/*" multiple>
<input id="in-camera" class="hidden-file" type="file" accept="image/*" capture="environment">
<input id="in-file" class="hidden-file" type="file" multiple>
<div id="pos-mask"></div>
<div id="pos-sheet">
  <div class="pos-head"><span id="pos-title">选择存储位置</span><button type="button" id="pos-cancel">取消</button></div>
  <div class="pos-sub" id="pos-sub"></div>
  <div class="pos-repo" id="pos-repo" style="display:none">
    <div class="pr-title">存到哪个仓库</div>
    <div class="seg">
      <button type="button" id="pos-repo-local">本地<small>云盘自带空间</small></button>
      <button type="button" id="pos-repo-blomp">Blomp<small id="pos-repo-blomp-sub">40GB 外部空间</small></button>
    </div>
    <label class="pos-enc"><input type="checkbox" id="pos-enc"><span>端到端加密后上传<small>浏览器里加密，Blomp 只存密文；不能在线预览，下载时输密码解密，密码忘了文件就打不开</small></span></label>
    <input id="pos-enc-pw" type="password" placeholder="设置加密密码（至少 8 位，务必记住）" autocomplete="new-password">
  </div>
  <div id="pos-list"></div>
  <div class="pos-foot">
    <button type="button" class="ghost" id="pos-new">＋ 新建文件夹</button>
    <button type="button" id="pos-ok">上传</button>
  </div>
</div>
<div id="gen-mask"></div>
<div id="gen-sheet" role="dialog" aria-modal="true"><div class="grab"></div>
  <div class="gen-head"><span id="gen-title"></span><button type="button" id="gen-x" aria-label="关闭">✕</button></div>
  <div id="gen-sub"></div><div id="gen-body"></div><div id="gen-err"></div><div id="gen-acts"></div>
</div>
<div id="act-mask"></div>
<div id="act-sheet"><div class="grab"></div><div id="act-body"></div></div>
<div id="batch-bar">
  <div class="batch-top"><b id="batch-count">已选 0 个</b><span class="spacer"></span>
    <button type="button" id="batch-all">全选</button>
    <button type="button" id="batch-cancel">取消</button></div>
  <div class="batch-ops" id="batch-ops"></div>
</div>
<div id="editor">
  <div class="ed-bar"><span class="ed-name" id="ed-name"></span>
    <button type="button" class="mini" id="ed-close">关闭</button>
    <button type="button" class="mini" id="ed-save">💾 保存</button></div>
  <textarea id="ed-text" placeholder="在这里写…"></textarea>
</div>
<div id="office-editor">
  <div class="ed-bar"><span class="ed-name" id="off-name"></span>
    <button type="button" class="mini" id="off-close">关闭</button>
    <button type="button" class="mini" id="off-save">💾 保存</button></div>
  <div id="off-body"></div>
</div>
<div id="toast"></div>
<div id="viewer">
  <div class="v-bar">
    <div class="v-name" id="v-name"></div>
    <button class="v-btn" id="v-star">☆ 收藏</button>
    <button class="v-btn" id="v-save">保存到相册</button>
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
var REPO = ${repoJson};
var FOLDERS = ${foldersJson};
var currentFolder = ''; // ''=全部（根目录+未上锁文件夹），否则为文件夹 id
var filter = 'all';
var keyword = '';
var viewList = [];
var viewIdx = -1;
var selectMode = false;
var selected = {};
var sortBy = 'time', sortAsc = false, viewMode = 'grid';
var repoFilter = 'all';
function repoTag(f) { return '<span class="repo-tag' + (f.storage === 'blomp' ? ' blomp' : '') + '">' + (f.storage === 'blomp' ? 'Blomp' : '本地') + '</span>' + (f.enc ? '<span class="repo-tag enc">🔐 加密</span>' : ''); }
function repoMatch(f) { return repoFilter === 'all' || (repoFilter === 'enc' ? !!f.enc : (f.storage || 'local') === repoFilter); }
try { sortBy = localStorage.getItem('drive-sort') || 'time'; sortAsc = localStorage.getItem('drive-sort-asc') === '1'; viewMode = localStorage.getItem('drive-view') || 'grid'; } catch (e) {}
function sortFiles(list) {
  var arr = list.slice();
  arr.sort(function (a, b) {
    var r = 0;
    if (sortBy === 'name') r = a.name.localeCompare(b.name, 'zh');
    else if (sortBy === 'size') r = a.size - b.size;
    else if (sortBy === 'type') r = kind(a).localeCompare(kind(b)) || a.name.localeCompare(b.name, 'zh');
    else r = a.created - b.created;
    return sortAsc ? r : -r;
  });
  return arr;
}
function sortbarHtml() {
  var opts = [['time','时间'],['name','名称'],['size','大小'],['type','类型']];
  return '<span class="sb-label">排序</span>' + opts.map(function (o) {
    return '<button type="button" data-sort="' + o[0] + '" class="' + (sortBy === o[0] ? 'on' : '') + '">' + o[1] + (sortBy === o[0] ? (sortAsc ? ' ↑' : ' ↓') : '') + '</button>';
  }).join('') + '<span class="spacer"></span>' +
  '<button type="button" data-viewmode="grid" class="' + (viewMode === 'grid' ? 'on' : '') + '">▦ 网格</button>' +
  '<button type="button" data-viewmode="list" class="' + (viewMode === 'list' ? 'on' : '') + '">☰ 列表</button>';
}
function renderSortbars() {
  var a = document.getElementById('sortbar'), b = document.getElementById('sortbar-cat');
  if (a) { a.innerHTML = sortbarHtml(); a.style.display = (currentFolder || keyword) ? 'flex' : 'none'; }
  if (b) b.innerHTML = sortbarHtml();
}
document.addEventListener('click', function (e) {
  var sb = e.target.closest('[data-sort]');
  if (sb) {
    if (sortBy === sb.dataset.sort) sortAsc = !sortAsc; else { sortBy = sb.dataset.sort; sortAsc = sortBy === 'name' || sortBy === 'type'; }
    try { localStorage.setItem('drive-sort', sortBy); localStorage.setItem('drive-sort-asc', sortAsc ? '1' : '0'); } catch (err) {}
    renderAll(); return;
  }
  var vm = e.target.closest('[data-viewmode]');
  if (vm) {
    viewMode = vm.dataset.viewmode;
    try { localStorage.setItem('drive-view', viewMode); } catch (err) {}
    renderAll();
  }
});
function listHtml(list) {
  var sorted = sortFiles(list);
  if (viewMode === 'list') return '<div class="rows">' + sorted.map(rowHtml).join('') + '</div>';
  var media = sorted.filter(function (f) { var k = kind(f); return k === 'image' || k === 'video'; });
  var others = sorted.filter(function (f) { var k = kind(f); return k !== 'image' && k !== 'video'; });
  var h = '';
  if (media.length) h += '<div class="grid">' + media.map(tileHtml).join('') + '</div>';
  if (others.length) h += '<div class="rows">' + others.map(rowHtml).join('') + '</div>';
  return h;
}

function extOf(name) {
  var t = (name || '').trim();
  var m = /\.([a-z0-9]{1,10})$/i.exec(t);
  return (m && t.length > m[0].length) ? m[1].toLowerCase() : '';
}
function kind(f) {
  var ext = extOf(f.name);
  var mime = f.mime || '';
  if (mime.indexOf('image/') === 0 || ['png','jpg','jpeg','gif','webp','svg','bmp','ico','heic','heif','avif'].indexOf(ext) >= 0) return 'image';
  if (mime.indexOf('video/') === 0 || ['mp4','mov','mkv','webm','avi','m4v'].indexOf(ext) >= 0) return 'video';
  if (mime.indexOf('audio/') === 0 || ['mp3','wav','flac','ogg','m4a','aac'].indexOf(ext) >= 0) return 'audio';
  if (ext === 'pdf' || mime === 'application/pdf') return 'pdf';
  if (ext === 'zip' || mime === 'application/zip') return 'zip';
  if (mime.indexOf('officedocument') >= 0 || ['docx','pptx','xlsx'].indexOf(ext) >= 0) return 'office';
  if (mime.indexOf('text/') === 0 || ['txt','md','log','csv','json'].indexOf(ext) >= 0) return 'text';
  return 'file';
}
function icon(f) {
  var ext = extOf(f.name);
  var mime = f.mime || '';
  var k = kind(f);
  if (k === 'audio') return '🎵';
  if (k === 'pdf') return '📕';
  if (k === 'zip' || ['rar','7z','tar','gz'].indexOf(ext) >= 0) return '🗜️';
  if (k === 'text') return '📄';
  if (k === 'office') return mime.indexOf('presentation') >= 0 || ext === 'pptx' ? '📽️'
    : mime.indexOf('spreadsheet') >= 0 || ext === 'xlsx' ? '📊' : '📄';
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
function toast(text, ms) {
  var el = document.getElementById('toast');
  el.textContent = text;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function () { el.classList.remove('show'); }, ms || 2600);
}

// ---------- 列表五态：加载中 / 空 / 无结果 / 出错（可重试）/ 有内容 ----------
function loadingHtml(label) {
  return '<div class="list-state" data-state="loading"><div class="spin"></div>' +
    '<div class="st-title">' + esc(label || '正在加载…') + '</div></div>' +
    '<div class="skel"><div class="skel-row"></div><div class="skel-row"></div><div class="skel-row"></div></div>';
}
function stateHtml(state, icon, title, sub, retry) {
  return '<div class="list-state" data-state="' + state + '"><div class="big">' + icon + '</div>' +
    '<div class="st-title">' + esc(title) + '</div>' +
    (sub ? '<div class="st-sub">' + esc(sub) + '</div>' : '') +
    (retry ? '<button type="button" class="tool-btn primary" data-retry="' + retry + '">重新加载</button>' : '') +
    '</div>';
}
function errorStateHtml(msg, retry) {
  return stateHtml('error', '⚠️', '加载失败', msg || '网络或服务器出错，稍后再试', retry || 'render');
}
document.addEventListener('click', function (e) {
  var r = e.target.closest('[data-retry]');
  if (!r) return;
  var k = r.dataset.retry;
  if (k === 'contacts') { ctLoaded = false; loadContacts(); }
  else if (k === 'dedupe') scanDedupe();
  else renderAll();
});

// ---------- 通用底部抽屉（密码输入 / 失败汇总 / ZIP 预览与进度）----------
// showGen({title, sub, body, acts:[{id,label,primary,danger}], locked, onAction})
// onAction(id) 返回 false = 不关抽屉（校验失败/进入下一步）；返回其他值 = 以该值关闭；
// 不写 onAction 时点按钮以按钮 id 关闭。点遮罩/✕/Esc 关闭为 null（locked 时不关）。
var genState = null;
function setGenErr(msg) {
  var el = document.getElementById('gen-err');
  el.textContent = msg || '';
  el.classList.toggle('show', !!msg);
}
function setGenActs(acts) {
  document.getElementById('gen-acts').innerHTML = (acts || []).map(function (a) {
    return '<button type="button" data-gen-act="' + a.id + '"' +
      (a.primary ? ' class="primary"' : a.danger ? ' class="danger"' : '') +
      (a.disabled ? ' disabled' : '') + '>' + esc(a.label) + '</button>';
  }).join('');
}
function setGenBody(html) { document.getElementById('gen-body').innerHTML = html; }
function closeGen(val) {
  if (!genState) return;
  var st = genState; genState = null;
  document.getElementById('gen-mask').classList.remove('open');
  document.getElementById('gen-sheet').classList.remove('open');
  setGenErr('');
  st.resolve(val === undefined ? null : val);
}
function showGen(o) {
  if (genState) closeGen(null);
  document.getElementById('gen-title').textContent = o.title || '';
  document.getElementById('gen-sub').textContent = o.sub || '';
  setGenBody(o.body || '');
  setGenErr('');
  setGenActs(o.acts || [{ id: 'ok', label: '知道了', primary: true }]);
  document.getElementById('gen-mask').classList.add('open');
  document.getElementById('gen-sheet').classList.add('open');
  return new Promise(function (resolve) {
    genState = { resolve: resolve, onAction: o.onAction || null, locked: !!o.locked, busy: false };
    var first = document.querySelector('#gen-body input');
    if (first) setTimeout(function () { try { first.focus(); } catch (e) {} }, 260);
  });
}
document.getElementById('gen-mask').addEventListener('click', function () {
  if (genState && !genState.locked && !genState.busy) closeGen(null);
});
document.getElementById('gen-x').addEventListener('click', function () {
  if (genState && !genState.locked && !genState.busy) closeGen(null);
});
document.addEventListener('keydown', function (e) {
  if (e.key === 'Escape' && genState && !genState.locked && !genState.busy) closeGen(null);
  if (e.key === 'Enter' && genState && !genState.busy && e.target.closest && e.target.closest('#gen-body input')) {
    var primary = document.querySelector('#gen-acts button.primary:not(:disabled)');
    if (primary) primary.click();
  }
});
document.getElementById('gen-acts').addEventListener('click', async function (e) {
  var btn = e.target.closest('[data-gen-act]');
  if (!btn || !genState || genState.busy) return;
  var id = btn.dataset.genAct;
  if (!genState.onAction) { closeGen(id); return; }
  genState.busy = true;
  var btns = document.querySelectorAll('#gen-acts button');
  btns.forEach(function (b) { b.disabled = true; });
  try {
    var val = await genState.onAction(id);
    if (!genState) return; // onAction 里已 closeGen
    genState.busy = false;
    if (val === false) {
      document.querySelectorAll('#gen-acts button').forEach(function (b) { b.disabled = false; });
      return;
    }
    closeGen(val === undefined ? id : val);
  } catch (err) {
    if (!genState) return;
    genState.busy = false;
    document.querySelectorAll('#gen-acts button').forEach(function (b) { b.disabled = false; });
    setGenErr(err && err.message ? err.message : '操作失败，稍后再试');
  }
});
function pwField(id, label, autocomplete) {
  return '<div class="gen-field"><label for="' + id + '">' + esc(label) + '</label>' +
    '<input id="' + id + '" type="password" autocomplete="' + (autocomplete || 'current-password') + '"></div>';
}
function pwToggleHtml() {
  return '<button type="button" class="mini-btn" id="gen-pw-toggle">👁 显示密码</button>';
}
function wirePwToggle() {
  var t = document.getElementById('gen-pw-toggle');
  if (!t) return;
  t.addEventListener('click', function () {
    var inputs = document.querySelectorAll('#gen-body input[type="password"], #gen-body input[data-pw]');
    var show = inputs.length && inputs[0].type === 'password';
    inputs.forEach(function (i) { i.type = show ? 'text' : 'password'; i.setAttribute('data-pw', '1'); });
    t.textContent = show ? '🙈 隐藏密码' : '👁 显示密码';
  });
}
function genVal(id) { var el = document.getElementById(id); return el ? el.value : ''; }
// 长任务进度（服务器一次请求完成，没有真实百分比：走马灯 + 已用时，不假报进度）
function progressHtml(stage) {
  return '<div class="prog-track"><div class="prog-fill"></div></div>' +
    '<div class="prog-text"><span id="gen-prog-stage">' + esc(stage) + '</span><br>' +
    '已用时 <span id="gen-prog-sec">0</span> 秒 · 文件越大越久，请勿关页面</div>';
}
function startProgTimer() {
  var t0 = Date.now();
  var timer = setInterval(function () {
    var el = document.getElementById('gen-prog-sec');
    if (!el) { clearInterval(timer); return; }
    el.textContent = Math.floor((Date.now() - t0) / 1000);
  }, 500);
  return timer;
}
function isAbortErr(e) { return e && (e.name === 'AbortError' || /abort/i.test(e.message || '')); }

function activeFiles() { return FILES.filter(function (f) { return !f.deleted; }); }
function trashFiles() { return FILES.filter(function (f) { return f.deleted; }); }
function folderById(id) { return FOLDERS.find(function (x) { return x.id === id; }); }
// 上锁文件夹里的文件只在文件夹内可见：主页近期/收藏、媒体页、全部列表与搜索都不出现
function inLockedFolder(f) {
  if (!f.folder) return false;
  var fo = folderById(f.folder);
  return !!(fo && fo.locked);
}
function publicFiles() { return activeFiles().filter(function (f) { return !inLockedFolder(f); }); }
function renderStats() {
  var total = 0, imgs = 0, vids = 0, trashSize = 0;
  var act = activeFiles();
  act.forEach(function (f) {
    total += f.size;
    var k = kind(f);
    if (k === 'image') imgs++;
    if (k === 'video') vids++;
  });
  trashFiles().forEach(function (f) { trashSize += f.size; });
  // 上锁未解锁文件夹的文件不在 FILES 里，用服务端汇总补进总空间/总数
  var hiddenCount = 0;
  FOLDERS.forEach(function (fo) {
    if (fo.locked && !fo.unlocked) { total += fo.size; hiddenCount += fo.count; }
  });
  var totalCount = act.length + hiddenCount;
  document.getElementById('st-size').textContent = fmtSize(total);
  document.getElementById('st-count').textContent = totalCount;
  document.getElementById('st-media').textContent = imgs + ' / ' + vids;
  document.getElementById('greet-usage').textContent =
    '已使用 ' + fmtSize(total) + ' · 共 ' + totalCount + ' 个文件（图片 ' + imgs + ' · 视频 ' + vids + '）· 存储上限官方未公布，进度条按每月 10GB 下载流量参照';
  // 进度条以每月约 10GB 下载流量为参照刻度（不是存储总容量）
  document.getElementById('greet-bar').style.width =
    Math.min(100, Math.max(3, total / 10737418240 * 100)) + '%';
  var blompSize = 0, blompCount = 0;
  act.forEach(function (f) { if (f.storage === 'blomp') { blompSize += f.size; blompCount++; } });
  document.getElementById('menu-storage').textContent =
    '已用 ' + fmtSize(total) + ' · ' + totalCount + ' 个文件' +
    (blompCount ? '（Blomp ' + fmtSize(blompSize) + ' · ' + blompCount + ' 个）' : '');
  var tc = trashFiles().length;
  document.getElementById('menu-trash').textContent =
    tc ? tc + ' 个文件 · ' + fmtSize(trashSize) : '空';
  renderBreakdownTools();
}

function renderBreakdownTools() {
  var act = publicFiles();
  var cats = [['image','图片','#38bdf8'],['video','视频','#a78bfa'],['audio','音乐','#34d399'],['doc','文档','#fbbf24'],['other','其他','#94a3b8']];
  var sums = {}; cats.forEach(function (c) { sums[c[0]] = 0; });
  act.forEach(function (f) {
    var k = kind(f);
    var c = k === 'image' ? 'image' : k === 'video' ? 'video' : k === 'audio' ? 'audio'
      : (k === 'pdf' || /\.(doc|docx|txt|md|xls|xlsx|csv|ppt|pptx)$/i.test(f.name)) ? 'doc' : 'other';
    sums[c] += f.size;
  });
  var tot = cats.reduce(function (t, c) { return t + sums[c[0]]; }, 0);
  var bd = document.getElementById('home-breakdown');
  if (bd) {
    bd.innerHTML = tot ? '<div class="bd-bar">' + cats.filter(function (c) { return sums[c[0]] > 0; }).map(function (c) {
        return '<span style="width:' + Math.max(1.5, sums[c[0]] / tot * 100) + '%;background:' + c[2] + '"></span>';
      }).join('') + '</div><div class="bd-legend">' + cats.filter(function (c) { return sums[c[0]] > 0; }).map(function (c) {
        return '<span><i style="background:' + c[2] + '"></i>' + c[1] + ' ' + fmtSize(sums[c[0]]) + '（' + Math.round(sums[c[0]] / tot * 100) + '%）</span>';
      }).join('') + '</div>' : '';
  }
  var tools = document.getElementById('menu-tools');
  if (tools) {
    var big = act.slice().sort(function (a, b) { return b.size - a.size; }).slice(0, 10);
    var emptyFolders = FOLDERS.filter(function (fo) { return !fo.locked && fo.count === 0; });
    tools.innerHTML =
      '<div style="font-weight:600;margin:4px 0 8px">📦 大文件排行（前 10）</div>' +
      (big.length ? big.map(function (f, i) {
        return '<div style="display:flex;justify-content:space-between;gap:12px;padding:7px 0;border-bottom:1px solid var(--border-soft);font-size:13.5px">' +
          '<span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + (i + 1) + '. ' + esc(f.name) + ' <small style="color:var(--faint)">' + esc(locName(f)) + '</small></span>' +
          '<b style="flex-shrink:0">' + fmtSize(f.size) + '</b></div>';
      }).join('') : '<div style="color:var(--faint);font-size:13px">还没有文件</div>') +
      '<div style="font-weight:600;margin:16px 0 8px">📂 空文件夹（' + emptyFolders.length + ' 个）</div>' +
      (emptyFolders.length
        ? '<div style="font-size:13.5px;line-height:1.9">' + emptyFolders.map(function (fo) { return esc(fo.name); }).join('、') + '</div>' +
          '<button type="button" class="tool-btn" id="clean-empty" style="margin-top:8px">清理这 ' + emptyFolders.length + ' 个空文件夹</button>'
        : '<div style="color:var(--faint);font-size:13px">没有空文件夹，很整齐 ✨</div>');
    var ce = document.getElementById('clean-empty');
    if (ce) ce.addEventListener('click', async function () {
      if (!confirm('删除这 ' + emptyFolders.length + ' 个空文件夹？里面没有文件，不影响任何文件。')) return;
      var ok = 0;
      for (var i = 0; i < emptyFolders.length; i++) {
        try { await folderApi('/folder/delete', { id: emptyFolders[i].id }); ok++; } catch (e) {}
      }
      FOLDERS = FOLDERS.filter(function (fo) { return emptyFolders.indexOf(fo) < 0; });
      toast('已清理 ' + ok + ' 个空文件夹');
      renderAll();
    });
  }
}
function selCls(f) { return (selectMode && selected[f.id]) ? ' selected' : ''; }
function tileHtml(f) {
  var k = kind(f);
  var thumb;
  if (f.enc) {
    thumb = '<div class="noimg">🔐</div><div class="play">加密</div>';
  } else if (f.chunked) {
    // 分片大文件没有缩略图，用图标 + 角标
    thumb = '<div class="noimg">' + (k === 'video' ? '🎬' : k === 'image' ? '🖼️' : icon(f)) + '</div><div class="play">大文件</div>';
  } else if (k === 'image') {
    thumb = '<img loading="lazy" draggable="false" src="/view/' + f.id + '" alt="" onerror="this.outerHTML=\\'<div class=noimg>🖼️</div>\\'">';
  } else {
    thumb = '<video preload="metadata" muted playsinline src="/view/' + f.id + '#t=0.1"></video><div class="play">▶</div>';
  }
  return '<div class="tile' + selCls(f) + '" data-file="' + f.id + '"><div class="thumb" data-open="' + f.id + '">' + thumb +
    '<span class="sel-check">✓</span>' +
    '<button type="button" class="star' + (f.fav ? ' on' : '') + '" data-fav="' + f.id + '" title="收藏">' + (f.fav ? '★' : '☆') + '</button></div>' +
    '<div class="tile-meta"><div class="tm"><div class="tile-name" title="' + esc(f.name) + '">' + esc(f.name) + '</div>' +
    '<div class="tile-sub">' + fmtSize(f.size) + ' · ' + fmtDate(f.created) + repoTag(f) + ((keyword || currentView === 'cat') ? ' · ' + esc(locName(f)) : '') + tagStr(f) + '</div></div>' +
    '<button type="button" class="dots" data-menu="' + f.id + '" title="操作">···</button></div></div>';
}
function rowHtml(f) {
  var openable = true; // 未知/无后缀文件点击时自动识别类型再打开
  return '<div class="row' + selCls(f) + '" data-file="' + f.id + '"><span class="sel-check">✓</span>' +
    '<div class="ico"' + (openable ? ' data-open="' + f.id + '" style="cursor:pointer"' : '') + '>' + icon(f) + '</div>' +
    '<div class="meta"' + (openable ? ' data-open="' + f.id + '" style="cursor:pointer"' : '') + '><div class="name" title="' + esc(f.name) + '">' + esc(f.name) + '</div>' +
    '<div class="sub">' + fmtSize(f.size) + ' · ' + fmtDate(f.created) + repoTag(f) + ((keyword || currentView === 'cat') ? ' · ' + esc(locName(f)) : '') + tagStr(f) + '</div></div>' +
    '<button class="mini starbtn' + (f.fav ? ' on' : '') + '" data-fav="' + f.id + '">' + (f.fav ? '★' : '☆') + '</button>' +
    '<button type="button" class="dots" data-menu="' + f.id + '" title="操作">···</button></div>';
}

function tagStr(f) { return (f.tags && f.tags.length) ? ' · 🏷️ ' + esc(f.tags.join(' / ')) : ''; }
function locName(f) { var fo = f.folder && folderById(f.folder); return fo ? '📁 ' + fo.name : '📂 未分类'; }
function render() {
  renderSortbars();
  renderStats();
  renderFolders();
  var box = document.getElementById('list');
  // 根目录无搜索：只看文件夹（含「未分类」），不平铺全部文件
  if (!currentFolder && !keyword && repoFilter === 'all') { box.innerHTML = ''; return; }
  var list = activeFiles().filter(function (f) {
    if (!repoMatch(f)) return false;
    if (keyword) {
      // 全局搜索：跨文件夹，上锁文件夹文件不出现
      if (inLockedFolder(f)) return false;
      return f.name.toLowerCase().indexOf(keyword) >= 0 || (f.tags || []).some(function (t) { return t.toLowerCase().indexOf(keyword) >= 0; });
    }
    if (!currentFolder) return !inLockedFolder(f);
    if (currentFolder === '__uncat__') return !f.folder;
    return f.folder === currentFolder;
  });
  if (!list.length) {
    box.innerHTML = keyword
      ? stateHtml('no-result', '🔍', '没有搜到「' + keyword + '」', '换个关键词试试，或清空搜索看全部文件')
      : repoFilter !== 'all'
        ? stateHtml('empty', '🗄️', '这个仓库里还没有文件', repoFilter === 'blomp' && !REPO.configured ? '先到「菜单 → 存储仓库」配置 Blomp，再上传时选 Blomp' : '上传时在「选择存储位置」里选这个仓库')
        : stateHtml('empty', '📂', '这个文件夹还是空的', '点右下角 + 上传，或把文件剪切/复制过来');
    return;
  }
  var html = keyword
    ? '<div class="month">搜索结果<span class="cnt">' + list.length + ' 个 · 点文件打开，··· 里可定位/复制/剪切</span></div>'
    : '';
  html += listHtml(list);
  box.innerHTML = html;
}

document.getElementById('repo-chips').addEventListener('click', function (e) {
  var b = e.target.closest('[data-repo-filter]'); if (!b) return;
  repoFilter = b.dataset.repoFilter;
  document.querySelectorAll('#repo-chips button').forEach(function (x) { x.classList.toggle('on', x === b); });
  render();
});
document.getElementById('search').addEventListener('input', function (e) {
  keyword = e.target.value.trim().toLowerCase();
  render();
});

// ---------- 查看器（大图 / 视频 / 音频 / PDF，可左右切换） ----------
var currentView = 'home';
function openViewer(id) {
  // 切换范围按当前页面：媒体页只切媒体、回收站只切回收站、云盘按筛选、主页全部
  viewList = FILES.filter(function (f) {
    var k = kind(f);
    if (f.enc) return false;
    if (k !== 'image' && k !== 'video' && k !== 'audio' && k !== 'pdf') return false;
    if (currentView === 'trash') return !!f.deleted;
    if (f.deleted) return false;
    if (currentView === 'media') return (k === 'image' || k === 'video') && !inLockedFolder(f);
    if (currentView === 'home' && inLockedFolder(f)) return false;
    if (currentView === 'drive') {
      if (keyword) {
        if (inLockedFolder(f)) return false;
        if (f.name.toLowerCase().indexOf(keyword) < 0 && !(f.tags || []).some(function (t) { return t.toLowerCase().indexOf(keyword) >= 0; })) return false;
      } else if (currentFolder === '__uncat__') { if (f.folder) return false; }
      else if (currentFolder) { if (f.folder !== currentFolder) return false; }
      else if (inLockedFolder(f)) return false;
    }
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
  if (f.chunked) {
    media.innerHTML = '<div style="color:#fff;text-align:center;padding:40px 24px;line-height:1.9">' +
      '<div style="font-size:52px">' + (k === 'video' ? '🎬' : '📦') + '</div>' +
      '<div style="font-size:17px;font-weight:600">大文件（' + fmtSize(f.size) + '），下载后观看</div>' +
      '<div style="opacity:.75;font-size:13px">超过 1GB 的文件分片保存，不能在线播放；点右上角「下载」拼回完整文件。文件很大时建议用电脑下载，手机下载请保持页面打开。</div></div>';
  }
  else if (k === 'image') media.innerHTML = '<img src="' + url + '" alt="">';
  else if (k === 'video') media.innerHTML = '<video src="' + url + '" controls playsinline autoplay></video>';
  else if (k === 'audio') media.innerHTML = '<audio src="' + url + '" controls autoplay></audio>';
  else media.innerHTML = '<iframe src="' + url + '"></iframe>';
  document.getElementById('v-name').textContent = f.name + ' · ' + fmtSize(f.size);
  document.getElementById('v-dl').href = '/download/' + f.id;
  document.getElementById('v-star').textContent = f.fav ? '★ 已收藏' : '☆ 收藏';
  document.getElementById('v-del').textContent = f.deleted ? '彻底删除' : '删除';
  document.getElementById('v-save').style.display = (k === 'image' || k === 'video') ? '' : 'none';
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


// ---------- MEGA 式 ··· 操作面板 + 长按多选 ----------
var actFile = null;
function fileById(id) { return FILES.find(function (x) { return x.id === id; }); }
function showDetail(f) {
  var fo = f.folder && folderById(f.folder);
  var ext = extOf(f.name).toUpperCase();
  var d = new Date(f.created);
  var when = d.getFullYear() + '-' + (d.getMonth() + 1) + '-' + d.getDate() + ' ' +
    String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
  var rows = [
    ['大小', fmtSize(f.size) + '（' + f.size.toLocaleString() + ' 字节）'],
    ['类型', (!f.mime || f.mime === 'application/octet-stream') ? '未识别（点文件自动识别）' : (ext ? ext + ' · ' : '') + f.mime],
    ['上传时间', when],
    ['所在位置', fo ? '📁 ' + fo.name : '📂 未分类'],
    ['收藏', f.fav ? '⭐ 已收藏' : '未收藏'],
    ['标签', (f.tags && f.tags.length) ? f.tags.join(' / ') : '无'],
  ];
  if (f.chunked) rows.push(['保存方式', '分片大文件（下载时拼回）']);
  if (f.deleted) rows.push(['状态', '在回收站 · ' + fmtDate(f.deleted) + ' 删除']);
  document.getElementById('act-body').innerHTML =
    '<div class="act-head"><div class="act-name">' + icon(f) + ' ' + esc(f.name) + '</div>' +
    '<div class="act-sub">文件详情</div></div><div class="detail-grid">' +
    rows.map(function (r) { return '<div class="dr"><b>' + r[0] + '</b><span>' + esc(r[1]) + '</span></div>'; }).join('') +
    '</div>';
  document.getElementById('act-mask').classList.add('open');
  document.getElementById('act-sheet').classList.add('open');
}
function openActionSheet(f) {
  actFile = f;
  var k = kind(f);
  var fo = f.folder && folderById(f.folder);
  var items = [];
  function item(act, ico, label, danger) {
    items.push('<button type="button" class="act-item' + (danger ? ' danger' : '') + '" data-act="' + act + '"><span class="ai">' + ico + '</span>' + label + '</button>');
  }
  item('info', 'ℹ️', '详细信息');
  item('select', '☑️', '选择');
  if (f.deleted) {
    item('restore', '↩️', '恢复到云盘');
    item('download', '⬇️', '下载');
    item('purge', '🗑️', '彻底删除', true);
  } else {
    item('fav', f.fav ? '★' : '☆', f.fav ? '取消收藏' : '收藏');
    if (k === 'image' || k === 'video') item('save', '🖼️', '保存到相册');
    item('download', '⬇️', '下载');
    item('rename', '✏️', '重命名');
    item('tags', '🏷️', '打标签' + ((f.tags && f.tags.length) ? '（' + f.tags.join(' / ') + '）' : ''));
    if (k === 'text') item('edit', '📝', '编辑文本');
    if (k === 'office') item('office', '✏️', '编辑 Office');
    else if (/\.(doc|ppt|xls)$/i.test(f.name) || f.mime === 'application/msword') item('office-legacy', '✏️', '编辑 Office（老格式）');
    if (k === 'file') item('sniff-open', '🔍', '识别并打开');
    item('copy', '📄', '复制到…');
    item('zip', '🗜️', '压缩为 ZIP');
    if (k === 'zip') item('unzip', '📂', '解压预览 / 解压');
    else if (/\.(rar|7z|tar|gz)$/i.test(f.name)) item('unzip-unsupported', '📂', '解压（仅支持 ZIP）');
    item('move', '✂️', '剪切（移动）到…');
    item('locate', '📍', '定位到所在文件夹');
    item('delete', '🗑️', '移至回收站', true);
  }
  document.getElementById('act-body').innerHTML =
    '<div class="act-head"><div class="act-name">' + esc(f.name) + '</div>' +
    '<div class="act-sub">' + fmtSize(f.size) + ' · ' + fmtDate(f.created) + (fo ? ' · 在「' + esc(fo.name) + '」' : '') + '</div></div>' +
    items.join('');
  document.getElementById('act-mask').classList.add('open');
  document.getElementById('act-sheet').classList.add('open');
}
function closeActionSheet() {
  document.getElementById('act-mask').classList.remove('open');
  document.getElementById('act-sheet').classList.remove('open');
  actFile = null;
}
document.getElementById('act-mask').addEventListener('click', closeActionSheet);
async function renameFileFlow(f) {
  var name = prompt('重命名文件', f.name);
  if (name === null) return;
  name = name.trim();
  if (!name) { toast('文件名不能为空'); return; }
  if (name === f.name) return;
  try {
    await folderApi('/rename', { fileId: f.id, name: name });
    f.name = name;
    renderAll();
    toast('已重命名');
  } catch (e) { toast(e.message); }
}
document.getElementById('act-body').addEventListener('click', function (e) {
  var btn = e.target.closest('[data-act]');
  if (!btn || !actFile) return;
  var f = actFile, act = btn.dataset.act;
  closeActionSheet();
  if (act === 'info') { showDetail(f); }
  else if (act === 'select') enterSelect(f.id);
  else if (act === 'fav') toggleFav(f);
  else if (act === 'save') saveToPhotos(f);
  else if (act === 'download') downloadFile(f);
  else if (act === 'rename') renameFileFlow(f);
  else if (act === 'tags') tagsFlow(f);
  else if (act === 'move') openPosSheet('move', null, f);
  else if (act === 'copy') openPosSheet('copy', null, f);
  else if (act === 'locate') locateFile(f);
  else if (act === 'edit') openEditor(f);
  else if (act === 'sniff-open') openFileSmart(f);
  else if (act === 'office') openOfficeEditor(f);
  else if (act === 'office-legacy') toast('doc/ppt/xls 是老格式，不能直接在线改。用 WPS/Office 打开后另存为 docx/pptx/xlsx 再上传，就能在这里改了', 6000);
  else if (act === 'zip') zipFilesFlow([f]);
  else if (act === 'unzip') unzipFlow(f);
  else if (act === 'unzip-unsupported') toast('只支持解压 ZIP，rar/7z/tar 等暂不支持');
  else if (act === 'delete') deleteFile(f, false);
  else if (act === 'restore') restoreFile(f);
  else if (act === 'purge') purgeFile(f, false);
});

// ---------- 文本文档 / 压缩 / 解压（客户端） ----------
var edFile = null;
async function newTextFlow(folderId) {
  var name = prompt('新建文本文档名称', '新建文本文档.txt');
  if (name === null) return;
  name = name.trim();
  if (!name) { toast('名称不能为空'); return; }
  var dest = folderId !== undefined ? folderId
    : (currentFolder && currentFolder !== '__uncat__' ? currentFolder : '');
  try {
    var j = await folderApi('/text/create', { name: name, folder: dest });
    FILES.unshift(j.file);
    renderAll();
    toast('已新建「' + j.file.name + '」');
    openEditor(j.file);
  } catch (e) { toast(e.message); }
}
async function openEditor(f) {
  try {
    var r = await fetch('/text/' + f.id);
    var j = await r.json().catch(function () { return {}; });
    if (!r.ok) throw new Error(j.error || '打开失败');
    edFile = f;
    document.getElementById('ed-name').textContent = '📝 ' + f.name;
    document.getElementById('ed-text').value = j.content || '';
    document.getElementById('editor').classList.add('open');
  } catch (e) { toast(e.message); }
}
document.getElementById('ed-close').addEventListener('click', function () {
  document.getElementById('editor').classList.remove('open');
  edFile = null;
});
document.getElementById('ed-save').addEventListener('click', async function () {
  if (!edFile) return;
  try {
    var j = await folderApi('/text/save', { fileId: edFile.id, content: document.getElementById('ed-text').value });
    edFile.size = j.size;
    renderAll();
    toast('💾 已保存');
  } catch (e) { toast(e.message); }
});
// ---------- Office 在线编辑（docx/pptx/xlsx，改文字/单元格，保存回原文件） ----------
var offFile = null, offHash = '', offSegs = [], offSaving = false;
function offDirty() {
  return offSegs.some(function (s) { return s.el.value !== s.orig; });
}
async function openOfficeEditor(f) {
  offFile = f; offHash = ''; offSegs = [];
  document.getElementById('off-name').textContent = '✏️ ' + f.name;
  var body = document.getElementById('off-body');
  body.innerHTML = '<div class="off-state">正在打开…</div>';
  document.getElementById('office-editor').classList.add('open');
  try {
    var r = await fetch('/office/' + f.id);
    var j = await r.json().catch(function () { return {}; });
    if (!r.ok) throw new Error(j.error || '打开失败');
    if (offFile !== f) return; // 已关掉/换了文件
    offHash = j.hash;
    var hint = j.kind === 'xlsx'
      ? '改单元格文字和数字，保存回原文件。公式单元格不在这里改；日期在表格里是数字序号，改之前留意。'
      : '按段落改文字，保存回原文件，版式和图片保持不变。段内局部加粗/变色在改过的段落里会统一。';
    var html = '<p class="off-hint">' + hint + '</p>';
    (j.groups || []).forEach(function (g) {
      html += '<div class="off-group">' + esc(g.label) + '</div>';
      (g.segments || []).forEach(function (s, i) {
        var ref = s.ref || ('第 ' + (i + 1) + ' 段');
        html += '<div class="off-seg"><div class="off-ref">' + esc(ref) +
          (s.kind === 'number' ? ' · 数字' : '') + '</div>' +
          '<textarea class="off-input" rows="1"></textarea></div>';
      });
    });
    body.innerHTML = html;
    var els = body.querySelectorAll('.off-input');
    var flat = [];
    (j.groups || []).forEach(function (g) { (g.segments || []).forEach(function (s) { flat.push(s); }); });
    offSegs = flat.map(function (s, i) {
      var el = els[i];
      el.value = s.text;
      el.rows = Math.min(6, Math.max(1, Math.ceil(s.text.length / 34) + s.text.split(String.fromCharCode(10)).length - 1));
      return { part: s.part, index: s.index, kind: s.kind, orig: s.text, el: el };
    });
    body.scrollTop = 0;
  } catch (e) {
    body.innerHTML = '<div class="off-state">' + esc(e.message || '打开失败') +
      '<br><button type="button" class="mini" id="off-retry">重试</button></div>';
    var rb = document.getElementById('off-retry');
    if (rb) rb.addEventListener('click', function () { openOfficeEditor(f); });
  }
}
function closeOfficeEditor() {
  if (offDirty() && !confirm('有没保存的修改，关掉就丢了。确定关闭？')) return;
  document.getElementById('office-editor').classList.remove('open');
  offFile = null; offSegs = []; offHash = '';
}
document.getElementById('off-close').addEventListener('click', closeOfficeEditor);
document.getElementById('off-save').addEventListener('click', async function () {
  if (!offFile || offSaving) return;
  var edits = offSegs.filter(function (s) { return s.el.value !== s.orig; })
    .map(function (s) { return { part: s.part, index: s.index, text: s.el.value }; });
  if (!edits.length) { toast('没有改动'); return; }
  offSaving = true;
  var btn = document.getElementById('off-save');
  btn.textContent = '保存中…';
  try {
    var j = await folderApi('/office/save', { fileId: offFile.id, baseHash: offHash, edits: edits });
    offHash = j.hash;
    offFile.size = j.size;
    offSegs.forEach(function (s) { s.orig = s.el.value; });
    renderAll();
    toast('💾 已保存回原文件');
  } catch (e) { toast(e.message, 6000); }
  offSaving = false;
  btn.textContent = '💾 保存';
});
// ZIP 名称校验：空名/只有 .zip/非法字符都不放行（不再静默用默认名）
function validateZipName(name) {
  var n = String(name || '').trim();
  if (!n) return { error: '压缩包名称不能为空' };
  if (n.length > 200) return { error: '名称太长（最多 200 字）' };
  if (/[\\\/:*?"<>|]/.test(n) || /[\\u0000-\\u001f]/.test(n)) return { error: '名称不能包含 \\ / : * ? " < > | 这些字符' };
  var stem = n.replace(/\\.zip$/i, '').trim();
  if (!stem) return { error: '压缩包名称不能为空（不能只有 .zip）' };
  if (/^\\.+$/.test(stem)) return { error: '压缩包名称不能只有点' };
  return { name: stem + '.zip' };
}
// ZIP 长任务抽屉：进度（走马灯+已用时）+ 取消（AbortController）
// run(signal) 返回结果；取消时抛 AbortError。注意：取消只是断开请求，
// 服务器若已写完文件，刷新后能看到成品——文案里如实说明，不假装已回滚。
async function zipJobDrawer(title, stage, run) {
  var ctrl = ('AbortController' in window) ? new AbortController() : null;
  var timer = null, settled = false;
  var genPromise = showGen({
    title: title, sub: '', locked: true,
    body: progressHtml(stage),
    acts: [{ id: 'cancel', label: '取消', danger: true }],
    onAction: function (id) {
      if (id === 'cancel' && ctrl && !settled) ctrl.abort();
      return false; // 等 run 结束再关
    },
  });
  timer = startProgTimer();
  try {
    var result = await run(ctrl ? ctrl.signal : undefined);
    settled = true;
    if (timer) clearInterval(timer);
    closeGen('done');
    await genPromise;
    return { ok: true, result: result };
  } catch (e) {
    settled = true;
    if (timer) clearInterval(timer);
    closeGen('error');
    await genPromise;
    return { ok: false, cancelled: isAbortErr(e), error: e };
  }
}
async function zipCreateFlow(opts) {
  // opts: {defName, sub, payload(name)} 先在抽屉里填名校验，再进进度/取消
  var namePromise = showGen({
    title: '🗜️ 压缩为 ZIP', sub: opts.sub,
    body: '<div class="gen-field"><label for="zip-name">压缩包名称</label>' +
      '<input id="zip-name" type="text" value="' + esc(opts.defName) + '"></div>' +
      '<div class="gen-note">名称不能为空，不能只有 .zip，也不能含 \\ / : * ? " < > | 。</div>',
    acts: [{ id: 'cancel', label: '取消' }, { id: 'ok', label: '开始压缩', primary: true }],
    onAction: function (id) {
      if (id === 'cancel') return null;
      var v = validateZipName(genVal('zip-name'));
      if (v.error) { setGenErr(v.error); return false; }
      return v.name;
    },
  });
  var zipName = await namePromise;
  if (!zipName) return null;
  var r = await zipJobDrawer('🗜️ 正在压缩', '服务器正在打包「' + zipName + '」…', function (signal) {
    return folderApi('/zip/create', opts.payload(zipName), signal);
  });
  if (!r.ok) {
    toast(r.cancelled ? '已取消压缩（如服务器已打包完成，刷新后能看到压缩包）' : (r.error.message || '压缩失败'), 5200);
    return null;
  }
  return r.result;
}
async function zipFilesFlow(list) {
  var total = list.reduce(function (t, f) { return t + f.size; }, 0);
  if (list.length > 500) { toast('文件太多（超过 500 个），不能压缩'); return; }
  if (total > 200 * 1024 * 1024) { toast('总大小超过 200MB 上限，不能压缩'); return; }
  var defName = list.length === 1 ? list[0].name.replace(/\.[^.]+$/, '') + '.zip' : '压缩包.zip';
  var dest = currentFolder && currentFolder !== '__uncat__' ? currentFolder : '';
  var j = await zipCreateFlow({
    defName: defName,
    sub: '把 ' + list.length + ' 个文件（' + fmtSize(total) + '）打包成一个 ZIP',
    payload: function (name) {
      return { fileIds: list.map(function (f) { return f.id; }), name: name, destFolder: dest };
    },
  });
  if (!j) return;
  FILES.unshift(j.file);
  exitSelect();
  renderAll();
  toast('🗜️ 已压缩为「' + j.file.name + '」');
}
async function zipFolderFlow(fo) {
  if (fo.locked && !fo.unlocked) { toast('这个文件夹已上锁，先解锁再压缩'); return; }
  var j = await zipCreateFlow({
    defName: fo.name + '.zip',
    sub: '把文件夹「' + fo.name + '」打包成一个 ZIP，压缩包放在未分类里',
    payload: function (name) { return { folderId: fo.id, name: name }; },
  });
  if (!j) return;
  FILES.unshift(j.file);
  renderAll();
  toast('🗜️ 已压缩为「' + j.file.name + '」（在未分类里）');
}
async function unzipFlow(f) {
  // 1) 解压预览：先看包里有什么、多大，再决定解不解
  var pv = await zipJobDrawer('📂 解压预览', '正在读取「' + f.name + '」的目录…', function (signal) {
    return folderApi('/zip/preview', { fileId: f.id }, signal);
  });
  if (!pv.ok) {
    toast(pv.cancelled ? '已取消' : (pv.error.message || '读取压缩包失败'), 5200);
    return;
  }
  var info = pv.result;
  var entries = info.entries || [];
  var notes = [];
  if (info.flattened) notes.push('包里有 ' + info.flattened + ' 个文件带子目录，解压时会拍平到同一文件夹');
  if (info.duplicates) notes.push('有 ' + info.duplicates + ' 个重名文件，解压时会自动改名加序号');
  var go = await showGen({
    title: '📂 解压预览 · ' + f.name,
    sub: '共 ' + info.count + ' 个文件，解压后 ' + fmtSize(info.totalSize) +
      '，将解压到新建文件夹「' + info.folderName + '」' + (notes.length ? '。' + notes.join('；') : ''),
    body: '<div class="gen-list">' + entries.slice(0, 100).map(function (e) {
      return '<div class="gen-row"><span class="gn" title="' + esc(e.path || e.name) + '">' + esc(e.name) +
        '</span><span class="gs">' + fmtSize(e.size) + '</span></div>';
    }).join('') + (entries.length > 100
      ? '<div class="gen-row"><span class="gn">…还有 ' + (entries.length - 100) + ' 个文件</span></div>' : '') + '</div>',
    acts: [{ id: 'cancel', label: '取消' }, { id: 'ok', label: '解压到新文件夹', primary: true }],
  });
  if (go !== 'ok') return;
  // 2) 真解压：进度 + 取消
  var r = await zipJobDrawer('📂 正在解压', '正在解压 ' + info.count + ' 个文件到「' + info.folderName + '」…', function (signal) {
    return folderApi('/zip/extract', { fileId: f.id }, signal);
  });
  if (!r.ok) {
    toast(r.cancelled ? '已取消解压（服务器收到取消会回滚；若已解压完成，刷新后能看到文件夹）'
      : (r.error.message || '解压失败'), 5200);
    return;
  }
  var j = r.result;
  FOLDERS.push({ id: j.folder.id, name: j.folder.name, locked: false, unlocked: false, count: 0, size: 0 });
  (j.files || []).forEach(function (nf) { FILES.push(nf); });
  FILES.sort(function (a, b) { return b.created - a.created; });
  currentFolder = j.folder.id;
  keyword = '';
  var si = document.getElementById('search'); if (si) si.value = '';
  showView('drive');
  renderAll();
  toast('📂 已解压 ' + (j.files || []).length + ' 个文件到「' + j.folder.name + '」');
}
document.getElementById('sheet-newtext').addEventListener('click', function () { setSheet(false); newTextFlow(); });
var fnt = document.getElementById('folder-newtext');
if (fnt) fnt.addEventListener('click', function () { newTextFlow(); });

function locateFile(f) {
  keyword = '';
  var si = document.getElementById('search'); if (si) si.value = '';
  currentFolder = f.folder || '__uncat__';
  showView('drive');
  renderAll();
  toast('已定位到「' + (f.folder && folderById(f.folder) ? folderById(f.folder).name : '未分类') + '」');
}
// ---------- 多选模式（长按进入，像苹果相册） ----------
function selectedFiles() { return FILES.filter(function (f) { return selected[f.id]; }); }
function enterSelect(id) {
  selectMode = true;
  selected = {};
  if (id) selected[id] = true;
  document.body.classList.add('selecting');
  syncSelectDom();
  updateBatchBar();
  if (navigator.vibrate) navigator.vibrate(15);
}
function exitSelect() {
  selectMode = false;
  selected = {};
  document.body.classList.remove('selecting');
  syncSelectDom();
  updateBatchBar();
}
function syncSelectDom() {
  document.querySelectorAll('[data-file]').forEach(function (el) {
    el.classList.toggle('selected', !!selected[el.dataset.file]);
  });
}
function toggleSelect(id) {
  if (selected[id]) delete selected[id]; else selected[id] = true;
  syncSelectDom();
  updateBatchBar();
}
function updateBatchBar() {
  var bar = document.getElementById('batch-bar');
  var list = selectedFiles();
  bar.classList.toggle('open', selectMode);
  document.getElementById('batch-count').textContent = '已选 ' + list.length + ' 个';
  var inTrash = list.length && list.every(function (f) { return f.deleted; });
  var ops = inTrash
    ? [['restore', '恢复'], ['download', '下载'], ['purge', '彻底删除', 1]]
    : [['download', '下载'], ['copy', '复制'], ['move', '剪切'], ['zip', '压缩'], ['batchrename', '批量改名'], ['fav', '收藏'], ['delete', '删除', 1]];
  document.getElementById('batch-ops').innerHTML = ops.map(function (o) {
    return '<button type="button" class="' + (o[2] ? 'danger' : '') + '" data-batch="' + o[0] + '">' + o[1] + '</button>';
  }).join('');
}
document.getElementById('batch-cancel').addEventListener('click', exitSelect);
document.getElementById('batch-all').addEventListener('click', function () {
  // 全选当前页面可见的卡片
  var view = document.querySelector('.view.on') || document;
  view.querySelectorAll('[data-file]').forEach(function (el) { selected[el.dataset.file] = true; });
  syncSelectDom();
  updateBatchBar();
});
document.getElementById('batch-ops').addEventListener('click', async function (e) {
  var btn = e.target.closest('[data-batch]');
  if (!btn) return;
  var list = selectedFiles();
  if (!list.length) { toast('先选几个文件'); return; }
  var act = btn.dataset.batch;
  if (act === 'download') {
    toast('开始下载 ' + list.length + ' 个文件');
    list.forEach(function (f, i) {
      setTimeout(function () { downloadFile(f); }, i * 450);
    });
    exitSelect();
  } else if (act === 'move') {
    openPosSheet('move', null, null, list);
  } else if (act === 'copy') {
    openPosSheet('copy', null, null, list);
  } else if (act === 'batchrename') {
    var prefix = prompt('批量重命名：输入统一前缀（后面自动加 01、02…，保留原扩展名）', '');
    if (prefix === null) return;
    prefix = prefix.trim();
    if (!prefix) { toast('前缀不能为空'); return; }
    if (!confirm('把选中的 ' + list.length + ' 个文件改名为「' + prefix + '01、' + prefix + '02…」？')) return;
    var sorted = sortFiles(list), okR = 0;
    for (var ri = 0; ri < sorted.length; ri++) {
      var m = sorted[ri].name.match(/\.[^.]+$/);
      var nn = prefix + String(ri + 1).padStart(2, '0') + (m ? m[0] : '');
      try { await folderApi('/rename', { fileId: sorted[ri].id, name: nn }); sorted[ri].name = nn; okR++; } catch (err) {}
    }
    toast('已批量重命名 ' + okR + ' 个');
    exitSelect(); renderAll();
  } else if (act === 'zip') {
    zipFilesFlow(list);
  } else if (act === 'fav') {
    var todo = list.filter(function (f) { return !f.fav; });
    for (var i = 0; i < todo.length; i++) {
      try {
        var r = await fetch('/fav/' + todo[i].id, { method: 'POST' });
        if (r.ok) { var j = await r.json(); todo[i].fav = !!j.fav; }
      } catch (err) {}
    }
    toast('已收藏 ' + todo.length + ' 个');
    exitSelect();
    renderAll();
  } else if (act === 'delete') {
    if (!confirm('把选中的 ' + list.length + ' 个文件移到回收站？之后还能恢复。')) return;
    var ok = 0;
    for (var i2 = 0; i2 < list.length; i2++) {
      try {
        var r2 = await fetch('/delete/' + list[i2].id, { method: 'POST' });
        if (r2.ok) { list[i2].deleted = Date.now(); ok++; }
      } catch (err) {}
    }
    toast('已移到回收站 ' + ok + ' 个');
    exitSelect();
    renderAll();
  } else if (act === 'restore') {
    var ok2 = 0;
    for (var i3 = 0; i3 < list.length; i3++) {
      try {
        var r3 = await fetch('/restore/' + list[i3].id, { method: 'POST' });
        if (r3.ok) { list[i3].deleted = 0; ok2++; }
      } catch (err) {}
    }
    toast('已恢复 ' + ok2 + ' 个');
    exitSelect();
    renderAll();
  } else if (act === 'purge') {
    if (!confirm('彻底删除选中的 ' + list.length + ' 个文件？这回真找不回来了。')) return;
    var ids = {};
    for (var i4 = 0; i4 < list.length; i4++) {
      try {
        var r4 = await fetch('/purge/' + list[i4].id, { method: 'POST' });
        if (r4.ok) ids[list[i4].id] = true;
      } catch (err) {}
    }
    FILES = FILES.filter(function (f) { return !ids[f.id]; });
    toast('已彻底删除 ' + Object.keys(ids).length + ' 个');
    exitSelect();
    renderAll();
  }
});
// 长按检测 + 多选时点卡片=勾选（捕获阶段拦在打开查看器之前）
var pressTimer = null, pressId = null, pressX = 0, pressY = 0, suppressClick = false;
document.addEventListener('pointerdown', function (e) {
  var card = e.target.closest('[data-file]');
  if (!card || e.target.closest('[data-menu]') || e.target.closest('[data-fav]')) return;
  pressId = card.dataset.file; pressX = e.clientX; pressY = e.clientY;
  clearTimeout(pressTimer);
  pressTimer = setTimeout(function () {
    if (!pressId) return;
    suppressClick = true;
    if (selectMode) toggleSelect(pressId); else enterSelect(pressId);
    pressId = null;
  }, 500);
}, true);
document.addEventListener('pointermove', function (e) {
  if (pressId && (Math.abs(e.clientX - pressX) > 12 || Math.abs(e.clientY - pressY) > 12)) {
    clearTimeout(pressTimer); pressId = null;
  }
}, true);
['pointerup', 'pointercancel'].forEach(function (ev) {
  document.addEventListener(ev, function () { clearTimeout(pressTimer); pressId = null; }, true);
});
document.addEventListener('contextmenu', function (e) {
  if (e.target.closest('[data-file]')) e.preventDefault();
}, true);
document.addEventListener('click', function (e) {
  if (suppressClick) { suppressClick = false; e.preventDefault(); e.stopPropagation(); return; }
  var menu = e.target.closest('[data-menu]');
  if (menu) {
    e.preventDefault(); e.stopPropagation();
    if (selectMode) { toggleSelect(menu.dataset.menu); return; }
    var f = fileById(menu.dataset.menu);
    if (f) openActionSheet(f);
    return;
  }
  if (selectMode) {
    var card = e.target.closest('[data-file]');
    if (card) {
      e.preventDefault(); e.stopPropagation();
      toggleSelect(card.dataset.file);
    }
  }
}, true);

// ---------- 删除（二次确认） ----------
async function deleteFile(f, inViewer) {
  if (f.deleted) return purgeFile(f, inViewer);
  if (!confirm('把「' + f.name + '」移到回收站？之后还能恢复。')) return;
  try {
    var r = await fetch('/delete/' + f.id, { method: 'POST' });
    if (!r.ok) throw new Error('del');
    f.deleted = Date.now();
    toast('已移到回收站');
    if (inViewer) {
      viewList = viewList.filter(function (x) { return x.id !== f.id; });
      if (!viewList.length) closeViewer();
      else { if (viewIdx >= viewList.length) viewIdx = viewList.length - 1; showCurrent(); }
    }
    renderAll();
  } catch (e) { toast('删除失败，稍后再试'); }
}
async function purgeFile(f, inViewer) {
  if (!confirm('彻底删除「' + f.name + '」？这回真找不回来了。')) return;
  try {
    var r = await fetch('/purge/' + f.id, { method: 'POST' });
    if (!r.ok) throw new Error('purge');
    FILES = FILES.filter(function (x) { return x.id !== f.id; });
    toast('已彻底删除');
    if (inViewer) {
      viewList = viewList.filter(function (x) { return x.id !== f.id; });
      if (!viewList.length) closeViewer();
      else { if (viewIdx >= viewList.length) viewIdx = viewList.length - 1; showCurrent(); }
    }
    renderAll();
  } catch (e) { toast('删除失败，稍后再试'); }
}
async function restoreFile(f) {
  try {
    var r = await fetch('/restore/' + f.id, { method: 'POST' });
    if (!r.ok) throw new Error('restore');
    f.deleted = 0;
    toast('已恢复到云盘');
    renderAll();
  } catch (e) { toast('恢复失败，稍后再试'); }
}
async function toggleFav(f) {
  try {
    var r = await fetch('/fav/' + f.id, { method: 'POST' });
    if (!r.ok) throw new Error('fav');
    var j = await r.json();
    f.fav = !!j.fav;
    toast(f.fav ? '已收藏 ⭐' : '已取消收藏');
    renderAll();
    if (document.getElementById('viewer').classList.contains('open')) showCurrent();
  } catch (e) { toast('操作失败，稍后再试'); }
}
// 点文件统一入口：已知类型直接打开；未知/无后缀先让服务器嗅探内容再打开
async function openFileSmart(f) {
  if (f.enc) { toast('加密文件不能在线预览，下载时输入加密密码解密'); downloadFile(f); return; }
  var k = kind(f);
  if (f.deleted) {
    if (k === 'image' || k === 'video' || k === 'audio' || k === 'pdf') openViewer(f.id);
    else toast('这个文件在回收站里，先恢复到云盘再打开');
    return;
  }
  if (k === 'text') { openEditor(f); return; }
  if (k === 'office') { openOfficeEditor(f); return; }
  if (k === 'zip') { unzipFlow(f); return; }
  if (k === 'image' || k === 'video' || k === 'audio' || k === 'pdf') { openViewer(f.id); return; }
  // 未知类型（多半无后缀）：嗅探内容，识别后回写 mime 并按真实类型打开
  toast('正在识别「' + f.name + '」的类型…');
  try {
    var j = await folderApi('/sniff', { fileId: f.id });
    f.mime = j.mime;
    renderAll();
    if (j.kind === 'text') { toast('识别为' + j.label + '，打开编辑'); openEditor(f); }
    else if (j.kind === 'office') { toast('识别为' + j.label); openOfficeEditor(f); }
    else if (j.kind === 'zip') { toast('识别为 ZIP 压缩包'); unzipFlow(f); }
    else if (j.kind === 'image' || j.kind === 'video' || j.kind === 'audio' || j.kind === 'pdf') {
      toast('识别为' + j.label); openViewer(f.id);
    }
    else if (j.kind === 'legacy-office') toast('识别为老格式 Office（doc/xls/ppt），不能直接在线改。用 WPS/Office 另存为 docx/pptx/xlsx 再上传', 6000);
    else if (j.kind === 'archive') toast('识别为' + j.label + '，云盘只支持解压 ZIP，这个请下载后用解压软件打开', 6000);
    else { toast('识别不出这个文件的类型，可以下载后用对应软件打开', 5200); showDetail(f); }
  } catch (e) { toast(e.message); }
}
document.addEventListener('click', function (e) {
  var fav = e.target.closest('[data-fav]');
  if (fav) {
    e.stopPropagation();
    var ff = FILES.find(function (x) { return x.id === fav.dataset.fav; });
    if (ff) toggleFav(ff);
    return;
  }
  var res = e.target.closest('[data-restore]');
  if (res) {
    var rf = FILES.find(function (x) { return x.id === res.dataset.restore; });
    if (rf) restoreFile(rf);
    return;
  }
  var pur = e.target.closest('[data-purge]');
  if (pur) {
    var pf = FILES.find(function (x) { return x.id === pur.dataset.purge; });
    if (pf) purgeFile(pf, false);
    return;
  }
  var open = e.target.closest('[data-open]');
  if (open) {
    var of = fileById(open.dataset.open);
    if (of) { openFileSmart(of); return; }
    openViewer(open.dataset.open); return;
  }
  var del = e.target.closest('[data-del]');
  if (del) {
    var f = FILES.find(function (x) { return x.id === del.dataset.del; });
    if (f) deleteFile(f, false);
  }
});
// ---------- 下载（分片文件浏览器逐片拼接，失败回退服务端拼接下载） ----------
function anchorDownload(f) {
  var a = document.createElement('a');
  a.href = '/download/' + f.id; a.download = f.name;
  document.body.appendChild(a); a.click(); a.remove();
}
async function fetchParts(f) {
  var r = await fetch('/parts/' + f.id);
  var j = await r.json().catch(function () { return {}; });
  if (!r.ok) throw new Error(j.error || '取分片失败');
  return j;
}
// 逐片拉取拼成 Blob（保存到相册用；大文件吃内存，调用方先提醒）
async function assembleBlob(f, onPct) {
  var info = await fetchParts(f);
  var bufs = [], done = 0;
  for (var i = 0; i < info.parts.length; i++) {
    var r = await fetch(info.parts[i].url);
    if (!r.ok) throw new Error('第 ' + (i + 1) + ' 片下载失败');
    bufs.push(await r.arrayBuffer());
    done += info.parts[i].size;
    if (onPct) onPct(Math.round(done / info.size * 100));
  }
  return new Blob(bufs, { type: f.mime || info.mime || 'application/octet-stream' });
}
async function downloadChunked(f) {
  try {
    var info = await fetchParts(f);
    // 桌面 Chrome/Edge：流式写盘，不占内存，多大都稳
    if (window.showSaveFilePicker) {
      var handle = await window.showSaveFilePicker({ suggestedName: f.name });
      var writable = await handle.createWritable();
      var done = 0;
      for (var i = 0; i < info.parts.length; i++) {
        var r = await fetch(info.parts[i].url);
        if (!r.ok || !r.body) throw new Error('第 ' + (i + 1) + ' 片下载失败');
        await r.body.pipeTo(writable, { preventClose: true });
        done += info.parts[i].size;
        toast('正在下载「' + f.name + '」' + Math.round(done / info.size * 100) + '%，别关页面');
      }
      await writable.close();
      toast('下载完成 ✓');
      return;
    }
    // 手机/其他浏览器：内存拼接，太大了先提醒，可改走系统下载
    if (f.size > 1610612736 && !confirm('这个文件 ' + fmtSize(f.size) + '，在手机浏览器里拼接可能失败或闪退，建议用电脑下载。\\n点「确定」继续拼接，点「取消」改用系统下载到「文件」。')) {
      anchorDownload(f);
      toast('已开始系统下载');
      return;
    }
    toast('正在拼接下载「' + f.name + '」，别关页面…');
    var blob = await assembleBlob(f, function (p) { toast('正在下载「' + f.name + '」' + p + '%，别关页面'); });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = f.name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 60000);
    toast('下载完成 ✓');
  } catch (e) {
    if (e && e.name === 'AbortError') return; // 用户在保存对话框点了取消
    anchorDownload(f);
    toast('拼接下载没成功，已改用系统下载');
  }
}
async function downloadEncrypted(f) {
  var pw = prompt('输入「' + f.name + '」的加密密码，解密后保存到本机（密码只在本机用，不上传）');
  if (pw === null) return;
  if (!pw) { toast('没输入密码，已取消'); return; }
  try {
    toast('正在下载密文并解密，别关页面…');
    var r = await fetch('/download/' + f.id);
    if (!r.ok) throw new Error('下载失败（' + r.status + '）');
    var ct = await r.arrayBuffer();
    var key = await vaultDerive(pw, f.encMeta.salt, f.encMeta.iter || 210000);
    var pt;
    try { pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.encMeta.iv) }, key, ct); }
    catch (e) { toast('密码不对，解密失败。文件没损坏，换对密码再试'); return; }
    var url = URL.createObjectURL(new Blob([pt], { type: f.mime || 'application/octet-stream' }));
    var a = document.createElement('a'); a.href = url; a.download = f.name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 60000);
    toast('解密完成 ✓');
  } catch (e) { toast(e.message || '解密下载失败，请重试'); }
}
function downloadFile(f) {
  if (f.enc) downloadEncrypted(f);
  else if (f.chunked) downloadChunked(f);
  else anchorDownload(f);
}
document.getElementById('v-dl').addEventListener('click', function (e) {
  var f = viewList[viewIdx];
  if (f && f.chunked) { e.preventDefault(); downloadChunked(f); }
});

// ---------- 保存到相册（Web Share 优先，下载回退） ----------
function savePref(kindName) {
  try { return localStorage.getItem('drive-save-' + kindName) !== '0'; } catch (e) { return true; }
}
function setSavePref(kindName, on) {
  try { localStorage.setItem('drive-save-' + kindName, on ? '1' : '0'); } catch (e) {}
}
['photo', 'video'].forEach(function (k) {
  var el = document.getElementById('pref-save-' + k);
  if (!el) return;
  el.checked = savePref(k);
  el.addEventListener('change', function () {
    setSavePref(k, el.checked);
    toast(el.checked ? '已打开：保存时弹出系统面板存入照片' : '已关掉：保存时直接下载到文件');
  });
});
async function saveToPhotos(f) {
  var k = kind(f);
  var prefOn = savePref(k === 'video' ? 'video' : 'photo');
  if (prefOn && navigator.share && navigator.canShare) {
    try {
      toast('正在准备文件…');
      var blob;
      if (f.chunked) {
        // 分片文件先逐片拼好再分享；太大时内存拼接可能闪退，先提醒
        if (f.size > 1610612736 && !confirm('这个文件 ' + fmtSize(f.size) + '，拼接保存到相册可能失败，建议先下载到「文件」或用电脑。\\n点「确定」继续拼接，点「取消」改下载。')) {
          downloadFile(f);
          return;
        }
        blob = await assembleBlob(f, function (p) { toast('正在拼接「' + f.name + '」' + p + '%，别关页面'); });
      } else {
        var r = await fetch('/view/' + f.id);
        if (!r.ok) throw new Error('fetch');
        blob = await r.blob();
      }
      var file = new File([blob], f.name, { type: f.mime || blob.type });
      if (navigator.canShare({ files: [file] })) {
        await navigator.share({ files: [file] });
        toast('在系统面板里选「存储' + (k === 'video' ? '视频' : '图像') + '」即可存进照片');
        return;
      }
    } catch (e) {
      if (e && e.name === 'AbortError') return; // 用户自己取消了分享面板
      // 其他失败走下载回退
    }
  }
  downloadFile(f);
  toast(prefOn ? '这台设备不支持直接存相册，已改为下载到文件' : '已开始下载到文件');
}
document.addEventListener('click', function (e) {
  var sv = e.target.closest('[data-save]');
  if (!sv) return;
  var f = FILES.find(function (x) { return x.id === sv.dataset.save; });
  if (f) saveToPhotos(f);
});
document.getElementById('v-save').addEventListener('click', function () {
  var f = viewList[viewIdx];
  if (f) saveToPhotos(f);
});
document.getElementById('v-star').addEventListener('click', function () {
  var f = viewList[viewIdx];
  if (f) toggleFav(f);
});

// ---------- 文件夹（新建/重命名/删除/密码锁/移动） ----------
function folderStats(fo) {
  // 已解锁/未上锁时文件都在 FILES 里现算；上锁未解锁用服务端汇总
  if (fo.locked && !fo.unlocked) return { count: fo.count, size: fo.size };
  var inside = activeFiles().filter(function (f) { return f.folder === fo.id; });
  return { count: inside.length, size: inside.reduce(function (s, f) { return s + f.size; }, 0) };
}
function renderFolders() {
  var bar = document.getElementById('folder-bar');
  var sec = document.getElementById('folders-sec');
  if (currentFolder) {
    var cur = folderById(currentFolder);
    var isUncat = currentFolder === '__uncat__';
    bar.style.display = 'flex';
    sec.style.display = 'none';
    document.getElementById('folder-bar-name').textContent =
      isUncat ? '📂 未分类' : (cur && cur.locked ? '🔒 ' : '📁 ') + (cur ? cur.name : '文件夹');
    document.getElementById('folder-lock').textContent = cur && cur.locked ? '🔒 改/取消密码' : '🔒 设置密码';
    ['folder-rename','folder-lock','folder-delete'].forEach(function (id) {
      document.getElementById(id).style.display = isUncat ? 'none' : '';
    });
  } else {
    bar.style.display = 'none';
    sec.style.display = '';
  }
  var box = document.getElementById('folders');
  var uncat = activeFiles().filter(function (f) { return !f.folder; });
  var uncatCard = uncat.length
    ? '<div class="folder-card" data-folder-open="__uncat__"><div class="fico">📂</div>' +
      '<div class="fname">未分类</div><div class="fsub">' + uncat.length + ' 个文件 · ' +
      fmtSize(uncat.reduce(function (t, f) { return t + f.size; }, 0)) + ' · 没放进文件夹的</div></div>'
    : '';
  if (!FOLDERS.length && !uncat.length) {
    box.innerHTML = stateHtml('empty', '📁', '还没有文件夹', '点右上「新建文件夹」把照片视频分门别类放；文件夹还能设置密码锁住');
    return;
  }
  box.innerHTML = '<div class="folder-grid">' + uncatCard + FOLDERS.map(function (fo) {
    var st = folderStats(fo);
    return '<div class="folder-card" data-folder-open="' + fo.id + '">' +
      '<button type="button" class="fmore" data-folder-menu="' + fo.id + '" title="文件夹操作">⋯</button>' +
      '<div class="fico">' + (fo.locked ? '🔐' : '📁') + '</div>' +
      '<div class="fname" title="' + esc(fo.name) + '">' + (fo.locked ? '🔒 ' : '') + esc(fo.name) + '</div>' +
      '<div class="fsub">' + st.count + ' 个文件 · ' + fmtSize(st.size) +
      (fo.locked ? (fo.unlocked ? ' · 已解锁' : ' · 已上锁') : '') + '</div></div>';
  }).join('') + '</div>';
}
async function folderApi(path, body, signal) {
  var r = await fetch(path, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body || {}), signal: signal || undefined,
  });
  var j = await r.json().catch(function () { return {}; });
  if (!r.ok) throw new Error(j.error || '操作失败，稍后再试');
  return j;
}
async function createFolderFlow() {
  var name = prompt('新建文件夹名称', '');
  if (name === null) return null;
  name = name.trim();
  if (!name) { toast('文件夹名称不能为空'); return null; }
  try {
    var j = await folderApi('/folder/create', { name: name });
    var fo = { id: j.id, name: j.name, locked: false, unlocked: false, count: 0, size: 0 };
    FOLDERS.push(fo);
    renderAll();
    toast('已创建文件夹「' + fo.name + '」');
    return fo;
  } catch (e) { toast(e.message); return null; }
}
async function copyFolderFlow(fo) {
  if (fo.locked && !fo.unlocked) { toast('这个文件夹已上锁，先解锁再复制'); return; }
  var name = prompt('复制文件夹「' + fo.name + '」为', fo.name + ' 副本');
  if (name === null) return;
  name = name.trim();
  if (!name) { toast('文件夹名称不能为空'); return; }
  toast('正在复制文件夹，文件多时稍等…');
  try {
    var j = await folderApi('/folder/copy', { id: fo.id, name: name });
    FOLDERS.push({ id: j.folder.id, name: j.folder.name, locked: false, unlocked: false, count: 0, size: 0 });
    (j.files || []).forEach(function (nf) { FILES.push(nf); });
    FILES.sort(function (a, b) { return b.created - a.created; });
    renderAll();
    toast('已复制为「' + j.folder.name + '」（' + (j.files || []).length + ' 个文件）');
  } catch (e) { toast(e.message); }
}
async function renameFolderFlow(fo) {
  var name = prompt('重命名文件夹', fo.name);
  if (name === null) return;
  name = name.trim();
  if (!name) { toast('文件夹名称不能为空'); return; }
  try {
    await folderApi('/folder/rename', { id: fo.id, name: name });
    fo.name = name;
    renderAll();
    toast('已重命名');
  } catch (e) { toast(e.message); }
}
async function deleteFolderFlow(fo) {
  if (fo.locked && !fo.unlocked) {
    toast('这个文件夹已上锁，先解锁再删除');
    return;
  }
  if (!confirm('删除文件夹「' + fo.name + '」？里面的文件不会删，会移到「未分类」。')) return;
  try {
    await folderApi('/folder/delete', { id: fo.id });
    FILES.forEach(function (f) { if (f.folder === fo.id) f.folder = ''; });
    FOLDERS = FOLDERS.filter(function (x) { return x.id !== fo.id; });
    if (currentFolder === fo.id) currentFolder = '';
    renderAll();
    toast('文件夹已删除，文件已移到未分类');
  } catch (e) { toast(e.message); }
}
async function folderPasswordFlow(fo) {
  var confirmCancelLock = false;
  var body =
    (fo.locked ? pwField('fp-old', '现在的密码') : '') +
    pwField('fp-new', fo.locked ? '新密码（至少 4 位，留空 = 取消密码锁）' : '设置密码（至少 4 位）', 'new-password') +
    pwField('fp-new2', '再输入一次新密码', 'new-password') +
    '<div style="margin-bottom:10px">' + pwToggleHtml() + '</div>' +
    '<div class="gen-note">上锁后里面的文件不在主页/媒体/搜索里出现，打开要输密码。密码只在本次输入时使用，不会明文显示在系统弹窗里。</div>';
  var genPromise = showGen({
    title: (fo.locked ? '🔒 改/取消密码 · ' : '🔒 设置密码 · ') + fo.name,
    sub: fo.locked ? '改密码或取消密码锁都要先验证现在的密码' : '给这个文件夹上锁',
    body: body,
    acts: [{ id: 'cancel', label: '取消' }, { id: 'ok', label: '保存', primary: true }],
    onAction: async function (id) {
      if (id === 'cancel') return null;
      var oldPw = fo.locked ? genVal('fp-old') : '';
      var newPw = genVal('fp-new');
      var newPw2 = genVal('fp-new2');
      if (fo.locked && !oldPw) { setGenErr('先输入现在的密码'); return false; }
      if (!newPw && !fo.locked) { setGenErr('密码不能为空，至少 4 位'); return false; }
      if (newPw && newPw.length < 4) { setGenErr('密码至少 4 位'); return false; }
      if (newPw && newPw !== newPw2) { setGenErr('两次输入的新密码不一样，请核对'); return false; }
      if (fo.locked && !newPw && !confirmCancelLock) {
        confirmCancelLock = true;
        setGenErr('确定取消「' + fo.name + '」的密码锁？里面的文件将恢复在主页/媒体/搜索里可见。再点一次「保存」确认取消。');
        return false;
      }
      setGenErr('');
      await folderApi('/folder/password', { id: fo.id, old: oldPw, new: newPw });
      fo.locked = !!newPw;
      fo.unlocked = !!newPw; // 刚设置/改完密码，本会话保持解锁
      return newPw ? 'locked' : 'unlocked';
    },
  });
  wirePwToggle();
  var done = await genPromise;
  if (!done) return;
  renderAll();
  toast(done === 'locked' ? '🔒 已上锁，本次登录内保持解锁' : '密码锁已取消');
}
async function unlockFolderFlow(fo) {
  var genPromise = showGen({
    title: '🔒「' + fo.name + '」已上锁',
    sub: '输入密码解锁，本次登录有效',
    body: pwField('fp-unlock', '文件夹密码') +
      '<div style="margin-bottom:4px">' + pwToggleHtml() + '</div>',
    acts: [{ id: 'cancel', label: '取消' }, { id: 'ok', label: '解锁', primary: true }],
    onAction: async function (id) {
      if (id === 'cancel') return null;
      var pw = genVal('fp-unlock');
      if (!pw) { setGenErr('请输入密码'); return false; }
      setGenErr('');
      var j = await folderApi('/folder/unlock', { id: fo.id, password: pw });
      fo.unlocked = true;
      // 服务端把该文件夹文件一并返回，合并进列表，不用刷新页面（上传选位置时不丢已选文件）
      (j.files || []).forEach(function (nf) {
        if (!FILES.some(function (x) { return x.id === nf.id; })) FILES.push(nf);
      });
      FILES.sort(function (a, b) { return b.created - a.created; });
      return 'ok';
    },
  });
  wirePwToggle();
  var done = await genPromise;
  if (!done) return false;
  renderAll();
  toast('🔓 已解锁「' + fo.name + '」');
  return true;
}
async function openFolder(fo) {
  if (fo.locked && !fo.unlocked) {
    if (!(await unlockFolderFlow(fo))) return;
  }
  currentFolder = fo.id;
  showView('drive');
  renderAll();
}
document.getElementById('folder-new').addEventListener('click', createFolderFlow);
var fn2=document.getElementById('folder-new2'); if(fn2) fn2.addEventListener('click', createFolderFlow);
document.getElementById('folder-back').addEventListener('click', function () {
  currentFolder = '';
  renderAll();
});
document.getElementById('folder-rename').addEventListener('click', function () {
  var fo = folderById(currentFolder); if (fo) renameFolderFlow(fo);
});
document.getElementById('folder-lock').addEventListener('click', function () {
  var fo = folderById(currentFolder); if (fo) folderPasswordFlow(fo);
});
document.getElementById('folder-delete').addEventListener('click', function () {
  var fo = folderById(currentFolder); if (fo) deleteFolderFlow(fo);
});
document.addEventListener('click', function (e) {
  var menu = e.target.closest('[data-folder-menu]');
  if (menu) {
    e.stopPropagation();
    var fo = folderById(menu.dataset.folderMenu);
    if (!fo) return;
    var act = prompt('文件夹「' + fo.name + '」操作：输入数字\\n1 打开\\n2 重命名\\n3 新建文件夹\\n4 复制文件夹\\n5 ' +
      (fo.locked ? '改/取消密码' : '设置密码锁') + '\\n6 删除文件夹（文件移到未分类）\\n7 压缩为 ZIP\\n8 在里面新建文本文档', '1');
    if (act === '1') openFolder(fo);
    else if (act === '2') renameFolderFlow(fo);
    else if (act === '3') createFolderFlow();
    else if (act === '4') copyFolderFlow(fo);
    else if (act === '5') folderPasswordFlow(fo);
    else if (act === '6') deleteFolderFlow(fo);
    else if (act === '7') zipFolderFlow(fo);
    else if (act === '8') newTextFlow(fo.id);
    return;
  }
  var card = e.target.closest('[data-folder-open]');
  if (card) {
    if (card.dataset.folderOpen === '__uncat__') {
      currentFolder = '__uncat__'; showView('drive'); renderAll(); return;
    }
    var fo2 = folderById(card.dataset.folderOpen);
    if (fo2) openFolder(fo2);
  }
});

// ---------- 选择存储位置面板（上传 / 移动共用） ----------
var posMode = ''; // 'upload' | 'move'
var posFiles = [];
var posMoveFile = null;
var posMoveFiles = null;
var posSel = ''; // ''=根目录
var posBusy = false;
var posRepo = 'local'; // 上传目标仓库 local | blomp
function renderPosRepo() {
  var blompBtn = document.getElementById('pos-repo-blomp');
  document.getElementById('pos-repo-local').classList.toggle('on', posRepo === 'local');
  blompBtn.classList.toggle('on', posRepo === 'blomp');
  blompBtn.disabled = !REPO.configured;
  document.getElementById('pos-repo-blomp-sub').textContent = REPO.configured ? '40GB 外部空间' : '未配置，去菜单→存储仓库';
  var enc = document.getElementById('pos-enc');
  if (posRepo !== 'blomp') enc.checked = false;
  document.getElementById('pos-enc-pw').style.display = enc.checked ? 'block' : 'none';
}
document.getElementById('pos-repo-local').addEventListener('click', function () { posRepo = 'local'; renderPosRepo(); });
document.getElementById('pos-repo-blomp').addEventListener('click', function () {
  if (!REPO.configured) { toast('Blomp 还没配置，先到「菜单 → 存储仓库」填写'); return; }
  posRepo = 'blomp'; renderPosRepo();
});
document.getElementById('pos-enc').addEventListener('change', function (e) {
  if (e.target.checked) {
    if (!REPO.configured) { e.target.checked = false; toast('加密上传需要先配置 Blomp 仓库'); return; }
    posRepo = 'blomp';
  }
  renderPosRepo();
});
function renderPosList() {
  var items = [{ id: '', name: '未分类', sub: '不放进任何文件夹', ico: '📂' }]
    .concat(FOLDERS.map(function (fo) {
      var st = folderStats(fo);
      return {
        id: fo.id, ico: fo.locked ? '🔐' : '📁',
        name: (fo.locked ? '🔒 ' : '') + fo.name,
        sub: st.count + ' 个文件 · ' + fmtSize(st.size) + (fo.locked && !fo.unlocked ? ' · 点选先解锁' : ''),
      };
    }));
  document.getElementById('pos-list').innerHTML = items.map(function (it) {
    return '<button type="button" class="pos-item' + (posSel === it.id ? ' sel' : '') + '" data-pos="' + it.id + '">' +
      '<span class="si">' + it.ico + '</span><span>' + esc(it.name) + '<small>' + esc(it.sub) + '</small></span>' +
      '<span class="pos-check">✓</span></button>';
  }).join('');
}
function openPosSheet(mode, files, moveFile, moveFiles) {
  posMode = mode;
  posFiles = files || [];
  posMoveFile = moveFile || null;
  posMoveFiles = moveFiles || null;
  posSel = (mode === 'move' || mode === 'copy') ? ((moveFile && moveFile.folder) || '') : (currentFolder === '__uncat__' ? '' : (currentFolder || ''));
  document.getElementById('pos-title').textContent = mode === 'move' ? '剪切（移动）到…' : mode === 'copy' ? '复制到…' : '选择存储位置';
  document.getElementById('pos-sub').textContent = (mode === 'move' || mode === 'copy')
    ? (posMoveFiles ? '把选中的 ' + posMoveFiles.length + ' 个文件' + (mode === 'copy' ? '复制' : '剪切') + '到选中的位置'
                    : '把「' + moveFile.name + '」' + (mode === 'copy' ? '复制' : '剪切') + '到选中的位置')
    : '已选择 ' + posFiles.length + ' 个文件，选好位置点「上传」开始传';
  document.getElementById('pos-ok').textContent = mode === 'move' ? '剪切到这里' : mode === 'copy' ? '复制到这里' : '上传';
  document.getElementById('pos-repo').style.display = mode === 'upload' ? 'block' : 'none';
  if (mode === 'upload') { posRepo = 'local'; document.getElementById('pos-enc').checked = false; document.getElementById('pos-enc-pw').value = ''; renderPosRepo(); }
  renderPosList();
  document.getElementById('pos-mask').classList.add('open');
  document.getElementById('pos-sheet').classList.add('open');
}
function closePosSheet() {
  document.getElementById('pos-mask').classList.remove('open');
  document.getElementById('pos-sheet').classList.remove('open');
  posMode = ''; posFiles = []; posMoveFile = null; posMoveFiles = null;
}
document.getElementById('pos-cancel').addEventListener('click', function () {
  if (posBusy) { toast('正在处理，等这一批完成'); return; }
  if (posMode === 'upload') toast('已取消上传');
  closePosSheet();
});
document.getElementById('pos-mask').addEventListener('click', function () {
  if (posBusy) return;
  if (posMode === 'upload') toast('已取消上传');
  closePosSheet();
});
document.getElementById('pos-list').addEventListener('click', async function (e) {
  var item = e.target.closest('[data-pos]');
  if (!item) return;
  var id = item.dataset.pos;
  if (id) {
    var fo = folderById(id);
    if (fo && fo.locked && !fo.unlocked) {
      if (!(await unlockFolderFlow(fo))) return; // 解锁失败不选中
    }
  }
  posSel = id;
  renderPosList();
});
document.getElementById('pos-new').addEventListener('click', async function () {
  var fo = await createFolderFlow();
  if (fo) { posSel = fo.id; renderPosList(); }
});
// 复制/剪切逐个执行：单个失败不中断其余；结束汇总成功/失败，失败的保持勾选可直接重试
async function runCopyMove(mode, list, dest) {
  var verb = mode === 'copy' ? '复制' : '剪切';
  var okCount = 0, failed = [];
  var okBtn = document.getElementById('pos-ok');
  for (var i = 0; i < list.length; i++) {
    okBtn.textContent = verb + '中 ' + (i + 1) + '/' + list.length + '…';
    try {
      if (mode === 'move') {
        await folderApi('/move', { fileId: list[i].id, folder: dest });
        list[i].folder = dest;
      } else {
        var cj = await folderApi('/copy', { fileId: list[i].id, folder: dest });
        if (cj.file) FILES.push(cj.file);
      }
      okCount++;
    } catch (e) {
      failed.push({ file: list[i], error: e && e.message ? e.message : '操作失败' });
    }
  }
  if (mode === 'copy') FILES.sort(function (a, b) { return b.created - a.created; });
  closePosSheet();
  // 保持勾选：成功的取消勾选，失败的留着（单文件操作时没有多选状态，不强行进入）
  if (selectMode) {
    if (failed.length) {
      selected = {};
      failed.forEach(function (x) { selected[x.file.id] = true; });
      updateBatchBar();
    } else {
      exitSelect();
    }
  }
  renderAll();
  if (selectMode) { syncSelectDom(); updateBatchBar(); }
  var fo = dest && folderById(dest);
  var destName = fo ? '「' + fo.name + '」' : '未分类';
  if (!failed.length) {
    toast('已' + verb + ' ' + okCount + ' 个文件到' + destName);
    return;
  }
  toast(verb + '完成：成功 ' + okCount + ' 个，失败 ' + failed.length + ' 个', 5200);
  await showGen({
    title: verb + '结果',
    sub: '成功 ' + okCount + ' 个（已到' + destName + '），失败 ' + failed.length + ' 个。' +
      (selectMode ? '失败的已保持勾选，处理好原因后可直接再点' + verb + '重试。' : '失败原因如下，处理好后可重新操作。'),
    body: '<div class="gen-list">' + failed.slice(0, 30).map(function (x) {
      return '<div class="gen-row"><span class="gn">❌ ' + esc(x.file.name) +
        '<span class="ge">' + esc(x.error) + '</span></span></div>';
    }).join('') + (failed.length > 30 ? '<div class="gen-row"><span class="gn">…还有 ' + (failed.length - 30) + ' 个失败</span></div>' : '') + '</div>',
    acts: [{ id: 'ok', label: '知道了', primary: true }],
  });
}
document.getElementById('pos-ok').addEventListener('click', async function () {
  if (posBusy) return;
  if (posMode === 'upload') {
    var files = posFiles, target = posSel;
    var encOn = document.getElementById('pos-enc').checked;
    var encPw = document.getElementById('pos-enc-pw').value;
    if (encOn && encPw.length < 8) { toast('加密密码至少 8 位'); document.getElementById('pos-enc-pw').focus(); return; }
    if (encOn && files.some(function (f) { return f.size > 200 * 1024 * 1024; })) { toast('加密上传单文件上限 200MB（浏览器内存加密），大文件请不加密存 Blomp'); return; }
    var opts = { storage: posRepo, enc: encOn, encPw: encPw };
    closePosSheet();
    startUpload(files, target, opts);
  } else if ((posMode === 'move' || posMode === 'copy') && (posMoveFile || posMoveFiles)) {
    posBusy = true;
    document.getElementById('pos-ok').disabled = true;
    try {
      await runCopyMove(posMode, posMoveFiles || [posMoveFile], posSel);
    } finally {
      posBusy = false;
      var okBtn = document.getElementById('pos-ok');
      okBtn.disabled = false;
    }
  }
});
document.addEventListener('click', function (e) {
  var mv = e.target.closest('[data-move]');
  if (!mv) return;
  var f = FILES.find(function (x) { return x.id === mv.dataset.move; });
  if (f) openPosSheet('move', null, f);
});

// ---------- 批量上传（逐个传，各自显示进度） ----------
var drop = document.getElementById('drop');
var queue = [];
var uploading = false;
drop.addEventListener('click', function () { document.getElementById('in-file').click(); });
drop.addEventListener('dragover', function (e) { e.preventDefault(); drop.classList.add('over'); });
drop.addEventListener('dragleave', function () { drop.classList.remove('over'); });
drop.addEventListener('drop', function (e) {
  e.preventDefault();
  drop.classList.remove('over');
  enqueue(e.dataTransfer.files);
});
['in-photo', 'in-camera', 'in-file'].forEach(function (id) {
  var el = document.getElementById(id);
  var lastSig = '', lastAt = 0;
  function picked() {
    var files = Array.prototype.slice.call(el.files || []);
    el.value = '';
    if (!files.length) { toast('没有选到文件，请再试一次'); return; }
    var sig = files.map(function (f) { return f.name + ':' + f.size; }).join('|');
    var now = Date.now();
    if (sig === lastSig && now - lastAt < 1500) return; // iOS 可能同时触发 input+change，防重复
    lastSig = sig; lastAt = now;
    enqueue(files);
  }
  el.addEventListener('change', picked);
  el.addEventListener('input', picked);
});

function enqueue(fileList) {
  var files = Array.prototype.slice.call(fileList || []);
  if (!files.length) { toast('没有选到文件，请再试一次'); return; }
  // 先即时反馈（iOS 选完不能没反应），再弹「选择存储位置」，选好点上传才真传
  toast('已选择 ' + files.length + ' 个文件');
  openPosSheet('upload', files, null);
}
function startUpload(files, targetFolder, opts) {
  var fo = targetFolder && folderById(targetFolder);
  toast('开始上传 ' + files.length + ' 个文件' + (fo ? '到「' + fo.name + '」' : '到未分类'));
  var box = document.getElementById('uploads');
  box.style.display = 'block';
  files.forEach(function (file) {
    var row = document.createElement('div');
    row.className = 'up-row';
    row.innerHTML = '<div class="up-top"><span class="up-name"></span><span class="up-pct">准备上传…</span></div><div class="up-bar"><div class="up-fill"></div></div>';
    row.querySelector('.up-name').textContent = file.name + '（' + fmtSize(file.size) + '）';
    box.appendChild(row);
    queue.push({ file: file, row: row, folder: targetFolder || '', opts: opts || { storage: 'local' } });
  });
  box.scrollIntoView({ behavior: 'smooth', block: 'center' });
  pump();
}
async function pump() {
  if (uploading) return;
  uploading = true;
  var done = 0, failed = 0;
  while (queue.length) {
    var job = queue.shift();
    var ok = await uploadOne(job.file, job.row, job.folder, job.opts);
    if (ok) done++; else failed++;
  }
  uploading = false;
  if (done) {
    toast('上传完成 ' + done + ' 个' + (failed ? '，失败 ' + failed + ' 个' : ''));
    try { sessionStorage.setItem('drive-view', currentView); sessionStorage.setItem('drive-folder', currentFolder); } catch (e) {}
    setTimeout(function () { location.reload(); }, 700);
  } else if (failed) {
    toast('上传失败，请检查网络后重试');
  }
}
function setPct(row, pct, text) {
  row.querySelector('.up-fill').style.width = pct + '%';
  row.querySelector('.up-pct').textContent = text;
}
function fetchTimeout(url, opts) {
  var ctrl = ('AbortController' in window) ? new AbortController() : null;
  if (ctrl) opts.signal = ctrl.signal;
  var timer = ctrl ? setTimeout(function () { ctrl.abort(); }, 20000) : null;
  return fetch(url, opts).then(function (r) { if (timer) clearTimeout(timer); return r; },
    function (e) { if (timer) clearTimeout(timer); throw e; });
}
var CHUNK_THRESHOLD = 900 * 1024 * 1024; // 超过 900MB 走分片（单对象上限约 1GB，留余量）
var CHUNK_SIZE = 200 * 1024 * 1024; // 每片约 200MB
async function encEncryptFile(file, pw, row) {
  setPct(row, 1, '浏览器加密中…');
  var salt = crypto.getRandomValues(new Uint8Array(16));
  var iv = crypto.getRandomValues(new Uint8Array(12));
  var key = await vaultDerive(pw, b64(salt), 210000);
  var ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, await file.arrayBuffer());
  return { blob: new Blob([ct], { type: 'application/octet-stream' }),
    meta: { v: 1, salt: b64(salt), iv: b64(iv), iter: 210000 } };
}
async function uploadOne(file, row, folder, opts) {
  opts = opts || { storage: 'local' };
  var upFile = file, encMeta = null;
  if (opts.enc) {
    try { var enc = await encEncryptFile(file, opts.encPw, row); upFile = enc.blob; encMeta = enc.meta; }
    catch (e) { row.classList.add('err'); setPct(row, 100, '加密失败，未上传'); return false; }
  }
  if (opts.storage === 'blomp' && upFile.size > 8 * 1024 * 1024)
    return uploadBlompMultipart(upFile, row, folder, opts, file.name, file.type, file.size, encMeta);
  if (opts.storage !== 'blomp' && upFile.size > CHUNK_THRESHOLD) return uploadChunked(file, row, folder);
  var origName = arguments[0].name, origType = arguments[0].type, origSize = arguments[0].size;
  file = upFile;
  setPct(row, 2, '连接中…');
  try {
    // 直传桶：先向服务器要临时通行证，再把文件直接传进桶，绕开平台 60 秒限制
    var r = await fetchTimeout('/upload-url', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: origName, type: origType, size: file.size, folder: folder || '', storage: opts.storage })
    });
    if (!r.ok) { var ej = await r.json().catch(function () { return {}; }); throw new Error(ej.error || 'url'); }
    var j = await r.json();
    await putDirect(j.url, file, function (loaded, total) {
      if (total) { var p = Math.round(loaded / total * 100); setPct(row, p, p + '%'); }
      else setPct(row, 50, '上传中…');
    });
    setPct(row, 99, '登记中…');
    var c = await fetchTimeout('/complete', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: j.id, name: origName, type: origType, size: origSize, folder: folder || '', storage: opts.storage, encMeta: encMeta })
    });
    if (!c.ok) { var cj2 = await c.json().catch(function () { return {}; }); throw new Error(cj2.error || 'complete'); }
    setPct(row, 100, '✓ 完成');
    return true;
  } catch (e) {
    if (file.size > 900 * 1024 * 1024) { row.classList.add('err'); setPct(row, 100, '上传没成功，网络中断或文件太大，请换个网络重试'); return false; }
    setPct(row, 0, '直传失败，改走服务器…');
    toast('直传没成功，正在改走服务器上传');
    return uploadViaServer(file, row, folder, opts, origName, origType, origSize, encMeta);
  }
}

// Blomp 大文件：8MB 分片经服务端转发（Blomp 无 CORS，浏览器直传会被拦），3 片并行，单片重试 3 次
function putPartViaServer(mp, partNumber, blob, onProgress) {
  return new Promise(function (resolve, reject) {
    var xhr = new XMLHttpRequest();
    xhr.open('POST', '/blomp-mp/part?id=' + encodeURIComponent(mp.id) +
      '&uploadId=' + encodeURIComponent(mp.uploadId) + '&partNumber=' + partNumber);
    xhr.setRequestHeader('content-type', 'application/octet-stream');
    var stall = setTimeout(function () { xhr.abort(); reject(new Error('stall')); }, 90000);
    xhr.upload.onprogress = function (e) {
      clearTimeout(stall);
      stall = setTimeout(function () { xhr.abort(); reject(new Error('stall')); }, 90000);
      if (onProgress) onProgress(e.loaded);
    };
    xhr.onload = function () { clearTimeout(stall);
      if (xhr.status >= 200 && xhr.status < 300) resolve();
      else { var m=''; try { m = JSON.parse(xhr.responseText).error || ''; } catch (e) {}
        reject(new Error(m || ('part' + xhr.status))); } };
    xhr.onerror = function () { clearTimeout(stall); reject(new Error('network')); };
    xhr.onabort = function () { clearTimeout(stall); reject(new Error('abort')); };
    xhr.send(blob);
  });
}
async function uploadBlompMultipart(file, row, folder, opts, origName, origType, origSize, encMeta) {
  var PART = 8 * 1024 * 1024;
  var totalParts = Math.ceil(file.size / PART);
  var doneBytes = 0, mp = null, nextPart = 0, failed = null;
  var inflight = {};
  function progress() {
    var loaded = doneBytes;
    for (var k in inflight) loaded += inflight[k];
    var pct = Math.min(99, Math.round(loaded / file.size * 100));
    setPct(row, pct, pct + '%（已传 ' + Math.round(doneBytes / 1048576) + '/' +
      Math.round(file.size / 1048576) + ' MB，共 ' + totalParts + ' 片）');
  }
  setPct(row, 1, '大文件分片上传到 Blomp（共 ' + totalParts + ' 片）…');
  try {
    var sr = await fetchTimeout('/blomp-mp/start', { method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: origName, size: file.size, folder: folder || '' }) });
    if (!sr.ok) { var se = await sr.json().catch(function(){return{};}); throw new Error(se.error || 'start'); }
    mp = await sr.json();
    async function worker() {
      while (!failed) {
        var i = nextPart++;
        if (i >= totalParts) return;
        var blob = file.slice(i * PART, Math.min((i + 1) * PART, file.size));
        var okPart = false, lastErr = null;
        for (var attempt = 0; attempt < 3 && !okPart && !failed; attempt++) {
          try {
            inflight[i] = 0;
            await putPartViaServer(mp, i + 1, blob, function (loaded) { inflight[i] = loaded; progress(); });
            okPart = true;
          } catch (e) {
            lastErr = e; inflight[i] = 0;
            if (attempt < 2) await new Promise(function (res) { setTimeout(res, 1500 * (attempt + 1)); });
          }
        }
        delete inflight[i];
        if (!okPart) { failed = lastErr || new Error('part'); return; }
        doneBytes += blob.size; progress();
      }
    }
    await Promise.all([worker(), worker(), worker()]);
    if (failed) throw failed;
    setPct(row, 99, '合并分片中…');
    var cr = await fetchTimeout('/blomp-mp/complete', { method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: mp.id, uploadId: mp.uploadId, name: origName, type: origType,
        size: origSize, folder: folder || '', encMeta: encMeta, partCount: totalParts }) });
    if (!cr.ok) { var ce = await cr.json().catch(function(){return{};}); throw new Error(ce.error || 'complete'); }
    setPct(row, 100, '✓ 完成');
    return true;
  } catch (e) {
    if (mp) fetch('/blomp-mp/abort', { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: mp.id, uploadId: mp.uploadId }) }).catch(function(){});
    row.classList.add('err');
    var msg = (e && e.message && /[\u4e00-\u9fff]/.test(e.message)) ? e.message : '上传没成功，网络中断，请换个网络重试';
    setPct(row, 100, msg);
    return false;
  }
}

// 大文件分片上传：切成约 200MB 一片逐片直传，进度按总字节算；
// 某片失败只重试该片（最多 3 次），最终失败清理已传分片，不留垃圾占空间
async function uploadChunked(file, row, folder) {
  var totalParts = Math.ceil(file.size / CHUNK_SIZE);
  if (totalParts > 100) {
    row.classList.add('err');
    setPct(row, 100, '文件太大了（上限约 20GB）');
    return false;
  }
  var parts = [];
  var doneBytes = 0;
  setPct(row, 1, '大文件分片上传（共 ' + totalParts + ' 片）…');
  try {
    for (var i = 0; i < totalParts; i++) {
      var start = i * CHUNK_SIZE;
      var blob = file.slice(start, Math.min(start + CHUNK_SIZE, file.size));
      var part = null;
      var lastErr = null;
      for (var attempt = 0; attempt < 3 && !part; attempt++) {
        try {
          var r = await fetchTimeout('/upload-url', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ name: file.name, type: file.type, size: blob.size, folder: folder || '', chunk: true })
          });
          if (!r.ok) throw new Error('url');
          var j = await r.json();
          var base = doneBytes;
          await putDirect(j.url, blob, function (loaded, total) {
            var p = Math.round((base + loaded) / file.size * 100);
            setPct(row, p, p + '%（第 ' + (i + 1) + '/' + totalParts + ' 片）');
          });
          part = { key: j.id, size: blob.size };
        } catch (e) {
          lastErr = e;
          if (attempt < 2) setPct(row, Math.round(doneBytes / file.size * 100), '第 ' + (i + 1) + ' 片没传上，重试中…');
        }
      }
      if (!part) throw lastErr || new Error('chunk');
      parts.push(part);
      doneBytes += blob.size;
    }
    setPct(row, 99, '登记中…');
    var c = await fetchTimeout('/complete-chunked', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: file.name, type: file.type, size: file.size, folder: folder || '', parts: parts })
    });
    if (!c.ok) {
      var cj = await c.json().catch(function () { return {}; });
      throw new Error(cj.error || '登记失败');
    }
    setPct(row, 100, '✓ 完成（大文件，下载后观看）');
    return true;
  } catch (e) {
    // 清理已传分片（尽力，失败也不挡报错）
    if (parts.length) {
      fetch('/chunk-cleanup', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ keys: parts.map(function (p) { return p.key; }) })
      }).catch(function () {});
    }
    row.classList.add('err');
    setPct(row, 100, '上传失败：' + (e && e.message ? e.message : '网络问题') + '，请重试');
    return false;
  }
}
function putDirect(url, file, onProgress) {
  return new Promise(function (resolve, reject) {
    var xhr = new XMLHttpRequest();
    xhr.open('PUT', url);
    var stall = setTimeout(function () { xhr.abort(); reject(new Error('stall')); }, 45000);
    xhr.upload.onprogress = function (e) {
      clearTimeout(stall);
      stall = setTimeout(function () { xhr.abort(); reject(new Error('stall')); }, 45000);
      if (onProgress) onProgress(e.loaded, e.lengthComputable ? e.total : 0);
    };
    xhr.onload = function () { clearTimeout(stall); if (xhr.status >= 200 && xhr.status < 300) resolve(); else reject(new Error('put' + xhr.status)); };
    xhr.onerror = function () { clearTimeout(stall); reject(new Error('network')); };
    xhr.onabort = function () { clearTimeout(stall); reject(new Error('abort')); };
    xhr.send(file);
  });
}
function uploadViaServer(file, row, folder, opts, origName, origType, origSize, encMeta) {
  return new Promise(function (resolve) {
    setPct(row, 0, '0%');
    var xhr = new XMLHttpRequest();
    xhr.open('POST', '/upload');
    xhr.setRequestHeader('x-file-name', encodeURIComponent(origName || file.name));
    xhr.setRequestHeader('x-file-type', origType || file.type || 'application/octet-stream');
    if (folder) xhr.setRequestHeader('x-folder', folder);
    if (opts && opts.storage) xhr.setRequestHeader('x-storage', opts.storage);
    if (encMeta) { xhr.setRequestHeader('x-enc-meta', encodeURIComponent(JSON.stringify(encMeta))); xhr.setRequestHeader('x-orig-size', String(origSize)); }
    var stall2 = setTimeout(function () { xhr.abort(); }, 60000);
    xhr.upload.onprogress = function (e) {
      clearTimeout(stall2);
      stall2 = setTimeout(function () { xhr.abort(); }, 60000);
      if (e.lengthComputable) {
        var p = Math.round(e.loaded / e.total * 100);
        setPct(row, p, p + '%');
      } else setPct(row, 50, '上传中…');
    };
    xhr.onload = function () {
      clearTimeout(stall2);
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
      clearTimeout(stall2);
      row.classList.add('err');
      setPct(row, 100, '网络错误，请重试');
      resolve(false);
    };
    xhr.onabort = function () {
      clearTimeout(stall2);
      row.classList.add('err');
      setPct(row, 100, '上传超时，请换个网络重试');
      resolve(false);
    };
    xhr.send(file);
  });
}



// ---------- 标签 / 分类 / 去重（客户端） ----------
async function tagsFlow(f) {
  var cur = (f.tags || []).join(', ');
  var v = prompt('给「' + f.name + '」打标签，多个用逗号分隔（清空=删掉全部标签，最多 10 个）', cur);
  if (v === null) return;
  var tags = v.split(/[,，;；]/).map(function (x) { return x.trim(); }).filter(Boolean).slice(0, 10);
  try {
    var j = await folderApi('/tags', { fileId: f.id, tags: tags });
    f.tags = j.tags || [];
    renderAll();
    toast(f.tags.length ? '🏷️ 已打标签：' + f.tags.join(' / ') : '标签已清空');
  } catch (e) { toast(e.message); }
}
function isDoc(f) {
  var ext = extOf(f.name);
  var k = kind(f);
  return k === 'pdf' || k === 'text' || k === 'office' || ['doc','xls','ppt','rtf','odt','epub'].indexOf(ext) >= 0;
}
function catMatch(f, cat) {
  if (cat === 'doc') return isDoc(f);
  if (cat === 'other') return kind(f) !== 'image' && kind(f) !== 'video' && kind(f) !== 'audio' && !isDoc(f);
  return kind(f) === cat;
}
var listMode = '', listValue = '', listTitle = '';
function openList(mode, value, title) {
  listMode = mode; listValue = value; listTitle = title;
  showView('cat');
  renderListView();
}
function renderListView() {
  var titleEl = document.getElementById('cat-title');
  var box = document.getElementById('cat-list');
  if (!titleEl || !box) return;
  titleEl.textContent = listTitle || '分类';
  var list = publicFiles().filter(function (f) {
    if (listMode === 'cat') return catMatch(f, listValue);
    if (listMode === 'tag') return (f.tags || []).indexOf(listValue) >= 0;
    if (listMode === 'fav') return !!f.fav;
    return false;
  });
  if (!list.length) {
    box.innerHTML = stateHtml('empty', '📂', '这里还没有文件',
      listMode === 'fav' ? '点文件右上角的 ☆ 就能收藏到这里' : '上传对应类型的文件后会出现在这里');
    return;
  }
  var html = '<div class="month">共 ' + list.length + ' 个<span class="cnt">跨文件夹 · 点文件打开，··· 里可定位/打标签</span></div>';
  html += listHtml(list);
  box.innerHTML = html;
}
document.addEventListener('click', function (e) {
  var c = e.target.closest('[data-cat]');
  if (c) {
    var names = { image: '🖼️ 图片', video: '🎬 视频', audio: '🎵 音乐', doc: '📄 文档', other: '📦 其他' };
    openList('cat', c.dataset.cat, names[c.dataset.cat] || '分类');
    return;
  }
  var tg = e.target.closest('[data-tag]');
  if (tg) openList('tag', tg.dataset.tag, '🏷️ ' + tg.dataset.tag);
});
var dedupeData = null;
function dupRowHtml(f, checked, unverified) {
  return '<label class="dup-row"><input type="checkbox" data-dup="' + f.id + '"' + (checked ? ' checked' : '') + '>' +
    '<span class="dn">' + esc(f.name) + '<span class="ds">📁 ' + esc(f.folderName) + ' · ' + fmtDate(f.created) +
    (f.fav ? ' · ⭐' : '') + ((f.tags && f.tags.length) ? ' · 🏷️ ' + esc(f.tags.join(' / ')) : '') + '</span></span>' +
    (f.keep && !unverified ? '<span class="keep-badge">保留</span>' : '') + '</label>';
}
function syncDupDelBtn() {
  var n = document.querySelectorAll('[data-dup]:checked').length;
  var btn = document.getElementById('dup-del');
  btn.style.display = n ? '' : 'none';
  btn.textContent = '删除勾选的 ' + n + ' 个到回收站';
}
async function scanDedupe() {
  var box = document.getElementById('dup-result');
  box.innerHTML = loadingHtml('正在扫描并计算内容哈希，文件多时稍等…');
  document.getElementById('dup-del').style.display = 'none';
  try {
    var j = await folderApi('/dedupe/scan', {});
    dedupeData = j;
    var html = '<div class="info-card">扫描了 ' + j.scanned + ' 个文件' +
      (j.skippedLocked ? '（上锁文件夹里 ' + j.skippedLocked + ' 个未参与）' : '') +
      '，确认重复 ' + j.dupCount + ' 个，删掉可省 ' + fmtSize(j.reclaim) + '。</div>';
    if (!j.groups.length) html += stateHtml('empty', '✨', '没有内容完全相同的文件', '云盘很整齐，不用清理');
    html += j.groups.map(function (g) {
      return '<div class="dup-group"><div class="dup-head">' + g.files.length + ' 个相同文件 · 每个 ' + fmtSize(g.size) +
        ' <small>哈希 ' + esc(g.hash) + '…</small></div>' +
        g.files.map(function (f) { return dupRowHtml(f, !f.keep, false); }).join('') + '</div>';
    }).join('');
    if (j.unverified && j.unverified.length) {
      html += '<div class="sec-title">⚠️ 未校验（大小相同，内容没比对）</div>' + j.unverified.map(function (g) {
        return '<div class="dup-group"><div class="dup-head">' + g.files.length + ' 个同大小文件 · 每个 ' + fmtSize(g.size) +
          ' <small>' + esc(g.reason) + '，默认不勾选，删前自己确认</small></div>' +
          g.files.map(function (f) { return dupRowHtml(f, false, true); }).join('') + '</div>';
      }).join('');
    }
    box.innerHTML = html;
    syncDupDelBtn();
  } catch (e) {
    box.innerHTML = errorStateHtml(e.message, 'dedupe');
  }
}
document.getElementById('dup-scan').addEventListener('click', scanDedupe);
document.getElementById('dup-result').addEventListener('change', syncDupDelBtn);
document.getElementById('dup-del').addEventListener('click', async function () {
  var ids = Array.prototype.map.call(document.querySelectorAll('[data-dup]:checked'), function (x) { return x.dataset.dup; });
  if (!ids.length) return;
  if (!confirm('把勾选的 ' + ids.length + ' 个文件移到回收站？之后还能恢复。')) return;
  var ok = 0;
  for (var i = 0; i < ids.length; i++) {
    try {
      var r = await fetch('/delete/' + ids[i], { method: 'POST' });
      if (r.ok) { var f = fileById(ids[i]); if (f) f.deleted = Date.now(); ok++; }
    } catch (err) {}
  }
  toast('已移到回收站 ' + ok + ' 个');
  renderAll();
  scanDedupe();
});

// ---------- 主页 / 媒体 / 回收站渲染 ----------
function miniTile(f) {
  var k = kind(f);
  var thumb;
  if (f.chunked) thumb = '<div class="noimg">' + (k === 'video' ? '🎬' : k === 'image' ? '🖼️' : icon(f)) + '</div><div class="play">大文件</div>';
  else if (k === 'image') thumb = '<img loading="lazy" draggable="false" src="/view/' + f.id + '" alt="" onerror="this.outerHTML=\\'<div class=noimg>🖼️</div>\\'">';
  else if (k === 'video') thumb = '<video preload="metadata" muted playsinline src="/view/' + f.id + '#t=0.1"></video><div class="play">▶</div>';
  else thumb = '<div class="noimg">' + icon(f) + '</div>';
  var open = (k !== 'file') ? ' data-open="' + f.id + '"' : '';
  return '<div class="tile' + selCls(f) + '" data-file="' + f.id + '"><div class="thumb"' + open + '>' + thumb +
    '<span class="sel-check">✓</span>' +
    '<button type="button" class="star' + (f.fav ? ' on' : '') + '" data-fav="' + f.id + '" title="收藏">' + (f.fav ? '★' : '☆') + '</button></div>' +
    '<div class="tile-meta"><div class="tm"><div class="tile-name" title="' + esc(f.name) + '">' + esc(f.name) + '</div>' +
    '<div class="tile-sub">' + fmtSize(f.size) + ' · ' + fmtDate(f.created) + '</div></div>' +
    '<button type="button" class="dots" data-menu="' + f.id + '" title="操作">···</button></div></div>';
}
function renderHome() {
  var act = publicFiles();
  ['image','video','audio','doc','other'].forEach(function (c) {
    var el = document.getElementById('cat-' + c + '-n');
    if (el) el.textContent = act.filter(function (f) { return catMatch(f, c); }).length + ' 个';
  });
  var tagCount = {};
  act.forEach(function (f) { (f.tags || []).forEach(function (t) { tagCount[t] = (tagCount[t] || 0) + 1; }); });
  var tagNames = Object.keys(tagCount).sort(function (a, b) { return tagCount[b] - tagCount[a]; });
  document.getElementById('home-tags').innerHTML = tagNames.length
    ? tagNames.map(function (t) { return '<button type="button" class="tag-chip" data-tag="' + esc(t) + '">🏷️ ' + esc(t) + ' <b>' + tagCount[t] + '</b></button>'; }).join('')
    : '<span style="color:var(--faint);font-size:13px">还没有标签，点文件 ···「打标签」添加</span>';
  var favs = act.filter(function (f) { return f.fav; }).slice(0, 6);
  document.getElementById('home-fav').innerHTML = favs.length
    ? '<div class="recent-grid">' + favs.map(miniTile).join('') + '</div>'
    : stateHtml('empty', '⭐', '还没有收藏', '点文件右上角的 ☆ 就能收藏');
  var recent = act.slice(0, 6);
  var hr=document.getElementById('home-recent'); if(hr) hr.innerHTML = recent.length
    ? '<div class="recent-grid">' + recent.map(miniTile).join('') + '</div>'
    : '<div class="empty"><div class="big">☁️</div>云盘还是空的，点右下角 + 上传第一批照片试试</div>';
}
function renderMedia() {
  var media = publicFiles().filter(function (f) { var k = kind(f); return k === 'image' || k === 'video'; });
  var box = document.getElementById('media-list');
  if (!media.length) {
    box.innerHTML = stateHtml('empty', '🎞️', '还没有图片和视频', '点右下角 + 上传照片或视频');
    return;
  }
  var groups = [], cur = null;
  media.forEach(function (f) {
    var d = new Date(f.created);
    var key = d.getFullYear() + '年' + (d.getMonth() + 1) + '月';
    if (!cur || cur.key !== key) { cur = { key: key, items: [] }; groups.push(cur); }
    cur.items.push(f);
  });
  box.innerHTML = groups.map(function (g) {
    return '<div class="month">' + g.key + '<span class="cnt">' + g.items.length + ' 个</span></div>' +
      '<div class="grid">' + g.items.map(tileHtml).join('') + '</div>';
  }).join('');
}
function renderTrash() {
  var trash = trashFiles().filter(function (f) { var fo = f.folder && folderById(f.folder); return !(fo && fo.locked && !fo.unlocked); }).slice().sort(function (a, b) { return b.deleted - a.deleted; });
  var box = document.getElementById('trash-list');
  if (!trash.length) {
    box.innerHTML = stateHtml('empty', '🗑️', '回收站是空的', '删除的文件会先放这里，可以恢复');
    return;
  }
  var old = trash.filter(function (f) { return Date.now() - f.deleted > 30 * 86400000; });
  var note = document.getElementById('trash-note');
  if (note) note.innerHTML = '删除的文件先放这里，可以恢复；彻底删除后就找不回来了。回收站里的文件仍占存储空间。' +
    (old.length ? '<br><b>⏰ 有 ' + old.length + ' 个文件删除超过 30 天（共 ' + fmtSize(old.reduce(function (t, f) { return t + f.size; }, 0)) + '），确认不要了可一键彻底删除：</b> ' +
      '<button type="button" class="tool-btn" id="purge-old" style="margin-top:6px">彻底删除这 ' + old.length + ' 个</button>' : '');
  var po = document.getElementById('purge-old');
  if (po) po.addEventListener('click', async function () {
    if (!confirm('彻底删除这 ' + old.length + ' 个超过 30 天的文件？找不回来了。')) return;
    var ids = {};
    for (var i = 0; i < old.length; i++) {
      try { var r = await fetch('/purge/' + old[i].id, { method: 'POST' }); if (r.ok) ids[old[i].id] = true; } catch (e) {}
    }
    FILES = FILES.filter(function (f) { return !ids[f.id]; });
    toast('已彻底删除 ' + Object.keys(ids).length + ' 个');
    renderAll();
  });
  box.innerHTML = '<div class="rows">' + trash.map(function (f) {
    var k = kind(f);
    var openable = (k !== 'file');
    return '<div class="row' + selCls(f) + '" data-file="' + f.id + '"><span class="sel-check">✓</span>' +
      '<div class="ico"' + (openable ? ' data-open="' + f.id + '" style="cursor:pointer"' : '') + '>' + (k === 'image' ? '🖼️' : k === 'video' ? '🎬' : icon(f)) + '</div>' +
      '<div class="meta"' + (openable ? ' data-open="' + f.id + '" style="cursor:pointer"' : '') + '><div class="name" title="' + esc(f.name) + '">' + esc(f.name) + '</div>' +
      '<div class="sub">' + fmtSize(f.size) + ' · ' + fmtDate(f.deleted) + ' 删除</div></div>' +
      '<button type="button" class="dots" data-menu="' + f.id + '" title="操作">···</button></div>';
  }).join('') + '</div>';
}
function renderAll() {
  var jobs = [
    [render, 'list'], [renderHome, 'home-fav'], [renderMedia, 'media-list'],
    [renderTrash, 'trash-list'], [renderListView, 'cat-list'],
  ];
  jobs.forEach(function (job) {
    try { job[0](); }
    catch (e) {
      var box = document.getElementById(job[1]);
      if (box) box.innerHTML = errorStateHtml(e && e.message ? e.message : '', 'render');
    }
  });
  if (selectMode) syncSelectDom();
}



// ---------- 联系人备份 ----------
var CONTACTS = [];
var ctLoaded = false;
var ctEditId = '';
function ctSplit(v) {
  return v.split(/[,，;；]/).map(function (x) { return x.trim(); }).filter(Boolean);
}
async function loadContacts() {
  if (ctLoaded) { renderContacts(); return; }
  var box = document.getElementById('ct-list');
  if (box) box.innerHTML = loadingHtml('正在加载联系人…');
  try {
    var r = await fetch('/contacts/list');
    var j = await r.json().catch(function () { return {}; });
    if (!r.ok) throw new Error(j.error || '服务器出错（' + r.status + '）');
    CONTACTS = j.contacts || [];
    ctLoaded = true;
    renderContacts();
  } catch (e) {
    if (box) box.innerHTML = errorStateHtml(e.message, 'contacts');
  }
}
function renderContacts() {
  var kw = (document.getElementById('ct-search').value || '').trim().toLowerCase();
  var list = CONTACTS.filter(function (c) {
    if (!kw) return true;
    return (c.name + ' ' + c.phones.join(' ') + ' ' + c.emails.join(' ') + ' ' + c.org).toLowerCase().indexOf(kw) >= 0;
  });
  var box = document.getElementById('ct-list');
  if (!CONTACTS.length) {
    box.innerHTML = stateHtml('empty', '📇', '还没有联系人', '点上面「导入 .vcf」把通讯录导进来，或手动新增');
    return;
  }
  if (!list.length) { box.innerHTML = stateHtml('no-result', '🔍', '没有匹配的联系人', '换个姓名、电话或邮箱关键词试试'); return; }
  box.innerHTML = '<div class="info-card" style="padding:10px 16px">共 ' + CONTACTS.length + ' 位联系人' +
    (kw ? '，匹配 ' + list.length + ' 位' : '') + '</div>' + list.map(function (c) {
    var lines = '';
    c.phones.forEach(function (ph) {
      lines += '📞 <a href="tel:' + esc(ph.replace(/[^+0-9]/g, '')) + '">' + esc(ph) + '</a><br>';
    });
    c.emails.forEach(function (em) {
      lines += '✉️ <a href="mailto:' + esc(em) + '">' + esc(em) + '</a><br>';
    });
    if (c.org) lines += '🏢 ' + esc(c.org) + '<br>';
    if (c.note) lines += '📝 ' + esc(c.note) + '<br>';
    return '<div class="item-card"><div class="it-name">' + esc(c.name || '（无姓名）') + '</div>' +
      '<div class="it-sub">' + lines + '</div>' +
      '<div class="item-acts">' +
      '<button type="button" class="mini-btn" data-ct-edit="' + c.id + '">编辑</button>' +
      '<button type="button" class="mini-btn danger" data-ct-del="' + c.id + '">删除</button>' +
      '</div></div>';
  }).join('');
}
document.getElementById('ct-search').addEventListener('input', renderContacts);
function ctOpenPanel(c) {
  ctEditId = c ? c.id : '';
  document.getElementById('ct-panel-title').textContent = c ? '编辑联系人' : '新增联系人';
  document.getElementById('ct-name').value = c ? c.name : '';
  document.getElementById('ct-phones').value = c ? c.phones.join(', ') : '';
  document.getElementById('ct-emails').value = c ? c.emails.join(', ') : '';
  document.getElementById('ct-org').value = c ? c.org : '';
  document.getElementById('ct-note').value = c ? c.note : '';
  document.getElementById('ct-panel').classList.add('open');
  document.getElementById('ct-panel').scrollIntoView({ behavior: 'smooth', block: 'center' });
}
document.getElementById('ct-add').addEventListener('click', function () { ctOpenPanel(null); });
document.getElementById('ct-cancel').addEventListener('click', function () {
  document.getElementById('ct-panel').classList.remove('open');
});
document.getElementById('ct-save').addEventListener('click', async function () {
  var body = {
    id: ctEditId || undefined,
    name: document.getElementById('ct-name').value.trim(),
    phones: ctSplit(document.getElementById('ct-phones').value),
    emails: ctSplit(document.getElementById('ct-emails').value),
    org: document.getElementById('ct-org').value.trim(),
    note: document.getElementById('ct-note').value.trim()
  };
  if (!body.name && !body.phones.length) { toast('至少填姓名或电话'); return; }
  try {
    var r = await fetch('/contacts/save', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body)
    });
    var j = await r.json();
    if (!r.ok) throw new Error(j.error || 'save');
    if (ctEditId) {
      CONTACTS = CONTACTS.map(function (c) { return c.id === ctEditId ? j.contact : c; });
    } else { CONTACTS.unshift(j.contact); }
    document.getElementById('ct-panel').classList.remove('open');
    renderContacts();
    toast('已保存');
  } catch (e) { toast('保存失败，稍后再试'); }
});
document.getElementById('ct-list').addEventListener('click', async function (e) {
  var ed = e.target.closest('[data-ct-edit]');
  if (ed) {
    var c = CONTACTS.find(function (x) { return x.id === ed.dataset.ctEdit; });
    if (c) ctOpenPanel(c);
    return;
  }
  var del = e.target.closest('[data-ct-del]');
  if (del) {
    var c2 = CONTACTS.find(function (x) { return x.id === del.dataset.ctDel; });
    if (!confirm('删除联系人「' + (c2 ? c2.name : '') + '」？')) return;
    try {
      var r = await fetch('/contacts/delete', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ id: del.dataset.ctDel })
      });
      if (!r.ok) throw new Error('del');
      CONTACTS = CONTACTS.filter(function (x) { return x.id !== del.dataset.ctDel; });
      renderContacts();
      toast('已删除');
    } catch (err) { toast('删除失败，稍后再试'); }
  }
});
// vCard 解析：支持多联系人、折行、FN/TEL/EMAIL/ORG/NOTE、转义字符
function parseVCard(text) {
  var unfolded = text.replace(/\\r\\n/g, '\\n').replace(/\\n[ \\t]/g, '');
  var cards = unfolded.split(/BEGIN:VCARD/i).slice(1);
  var out = [];
  cards.forEach(function (card) {
    var c = { name: '', phones: [], emails: [], org: '', note: '' };
    var nName = '';
    card.split('\\n').forEach(function (line) {
      var idx = line.indexOf(':');
      if (idx < 0) return;
      var key = line.slice(0, idx).split(';')[0].toUpperCase().trim();
      var val = line.slice(idx + 1).trim()
        .replace(/\\\\n/gi, '\\n').replace(/\\\\,/g, ',').replace(/\\\\;/g, ';').replace(/\\\\\\\\/g, '\\\\');
      if (key === 'FN') c.name = val;
      else if (key === 'N') nName = val.split(';').filter(Boolean).join('');
      else if (key === 'TEL') { if (val) c.phones.push(val); }
      else if (key === 'EMAIL') { if (val) c.emails.push(val); }
      else if (key === 'ORG') c.org = val.split(';').filter(Boolean).join(' ');
      else if (key === 'NOTE') c.note = val;
    });
    if (!c.name) c.name = nName;
    if (c.name || c.phones.length || c.emails.length) out.push(c);
  });
  return out;
}
document.getElementById('in-vcf').addEventListener('change', async function (e) {
  var file = e.target.files && e.target.files[0];
  e.target.value = '';
  if (!file) return;
  try {
    var text = await file.text();
    var parsed = parseVCard(text);
    if (!parsed.length) { toast('这个文件里没解析到联系人'); return; }
    if (!confirm('解析到 ' + parsed.length + ' 位联系人，导入到云盘？（与已有联系人重复的会跳过）')) return;
    var r = await fetch('/contacts/import', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ contacts: parsed })
    });
    var j = await r.json();
    if (!r.ok) throw new Error(j.error || 'import');
    ctLoaded = false;
    await loadContacts();
    toast('导入完成：新增 ' + j.added + ' 位' + (j.skipped ? '，跳过重复 ' + j.skipped + ' 位' : ''));
  } catch (err) { toast('导入失败，确认文件是 .vcf 格式'); }
});

// ---------- 存储仓库设置（Blomp 配置：密钥不回显，只显示尾号）----------
function stStatus(text, cls) {
  var el = document.getElementById('st-status');
  el.textContent = text; el.className = 'st-status' + (cls ? ' ' + cls : '');
}
function renderRepoState() {
  document.getElementById('menu-repo-state').textContent = REPO.configured
    ? '本地 + Blomp（' + REPO.bucket + ' · Key 尾号 ' + REPO.accessKeyTail + '）'
    : '本地仓库 · Blomp 未配置';
  document.getElementById('st-endpoint').value = REPO.endpoint || 'https://storage.blomp.com';
  document.getElementById('st-region').value = REPO.region || 'us-east-1';
  document.getElementById('st-bucket').value = REPO.bucket || '';
  document.getElementById('st-access').placeholder = REPO.configured ? '已保存（尾号 ' + REPO.accessKeyTail + '），留空=不改' : '填写 Access Key';
  document.getElementById('st-secret').placeholder = REPO.configured ? '已保存，留空=不改' : '填写 Secret Key';
  stStatus(REPO.configured ? 'Blomp 已配置，上传时可选存到 Blomp。改 Key 时填新值再保存，留空保持原值。'
    : '还没配置 Blomp。填好 Bucket 和 Key 后先「测试连接」，成功再保存。', REPO.configured ? 'ok' : '');
}
function stBody() {
  return { endpoint: document.getElementById('st-endpoint').value.trim(),
    region: document.getElementById('st-region').value.trim(),
    bucket: document.getElementById('st-bucket').value.trim(),
    accessKey: document.getElementById('st-access').value.trim(),
    secretKey: document.getElementById('st-secret').value.trim() };
}
async function stCall(path, busyText, doneText) {
  var btns = [document.getElementById('st-test'), document.getElementById('st-save')];
  btns.forEach(function (b) { b.disabled = true; });
  stStatus(busyText);
  try {
    var r = await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(stBody()) });
    var j = await r.json().catch(function () { return {}; });
    if (!r.ok) throw new Error(j.error || '操作失败，稍后再试');
    if (j.blomp) { REPO = j.blomp; document.getElementById('st-access').value = ''; document.getElementById('st-secret').value = ''; renderRepoState(); }
    stStatus(doneText, 'ok'); toast(doneText);
  } catch (e) { stStatus(e.message + '。已填内容保留，改好后重试。', 'err'); }
  btns.forEach(function (b) { b.disabled = false; });
}
document.getElementById('st-test').addEventListener('click', function () { stCall('/storage/test', '正在连接 Blomp…', '连接成功，Bucket 可访问，可以保存了'); });
document.getElementById('st-save').addEventListener('click', function () { stCall('/storage/config', '正在保存配置…', '仓库配置已保存'); });
renderRepoState();

// ---------- 密码保管器（端到端加密：WebCrypto PBKDF2 + AES-GCM） ----------
var vaultMeta = null;      // {exists, salt, iterations, checkIv, checkCt}
var vaultKey = null;       // 解锁后的 CryptoKey，只在内存
var vaultItems = [];       // 解密后的记录，只在内存
var vaultEditId = '';
var vaultShown = {};       // id -> 是否显示密码
var VAULT_ITER = 310000;
function b64(buf) {
  var bytes = new Uint8Array(buf), bin = '';
  for (var i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}
function unb64(str) {
  var bin = atob(str), bytes = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}
async function vaultDerive(pw, saltB64, iterations) {
  var km = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: unb64(saltB64), iterations: iterations, hash: 'SHA-256' },
    km, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function vaultEncrypt(key, obj) {
  var iv = crypto.getRandomValues(new Uint8Array(12));
  var ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key,
    new TextEncoder().encode(JSON.stringify(obj)));
  return { iv: b64(iv), ct: b64(ct) };
}
async function vaultDecrypt(key, ivB64, ctB64) {
  var pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(ivB64) }, key, unb64(ctB64));
  return JSON.parse(new TextDecoder().decode(pt));
}
function vaultLock() {
  vaultKey = null; vaultItems = []; vaultShown = {}; vaultEditId = '';
  renderVault();
}
async function initVault() {
  if (vaultKey) { renderVault(); return; }
  try {
    var r = await fetch('/vault/meta');
    vaultMeta = await r.json();
    renderVault();
  } catch (e) { toast('保管器加载失败，稍后再试'); }
}
function renderVault() {
  var box = document.getElementById('vault-body');
  if (!vaultMeta) { box.innerHTML = '<div class="info-card">正在加载…</div>'; return; }
  if (!vaultMeta.exists) {
    box.innerHTML =
      '<div class="info-card"><b>这是端到端加密的密码保管器。</b>你设一个独立的主密码（和云盘登录密码分开），' +
      '所有记录在你的浏览器里用主密码派生的密钥加密后才上传，服务器上只有密文，云盘管理员和服务器都看不到你的密码。</div>' +
      '<div class="warn-card">⚠️ <b>主密码忘了无法恢复</b>，里面的记录将永远解不开（这正是加密的意义）。' +
      '请设一个你记得住、又足够强的密码，并建议设置后导出一份加密备份文件存好。</div>' +
      '<div class="edit-panel open">' +
      '<div class="ep-title">设置主密码（至少 8 位）</div>' +
      '<input id="vt-new1" type="password" placeholder="主密码" autocomplete="new-password">' +
      '<input id="vt-new2" type="password" placeholder="再输入一次确认" autocomplete="new-password">' +
      '<div class="item-acts"><button type="button" class="tool-btn primary" id="vt-setup">创建保管器</button>' +
      '<label class="tool-btn" for="in-vault-import">导入加密备份恢复</label></div></div>' +
      '<input id="in-vault-import" class="hidden-file" type="file" accept=".json,application/json">';
    document.getElementById('vt-setup').addEventListener('click', vaultSetup);
    bindVaultImport();
    return;
  }
  if (!vaultKey) {
    box.innerHTML =
      '<div class="info-card">🔐 保管器已锁定。输入主密码解锁，密钥只存在当前页面内存里，刷新或点「锁定」即重新上锁。</div>' +
      '<div class="edit-panel open">' +
      '<div class="ep-title">输入主密码</div>' +
      '<input id="vt-pw" type="password" placeholder="主密码" autocomplete="current-password">' +
      '<div class="item-acts"><button type="button" class="tool-btn primary" id="vt-unlock">解锁</button></div>' +
      '<div style="margin-top:14px;text-align:center"><button type="button" class="mini-btn" id="vt-reset-open" style="color:var(--danger,#dc2626)">忘记主密码？清空重置保管器</button></div></div>' +
      '<div class="edit-panel" id="vt-reset-panel">' +
      '<div class="warn-card">⚠️ <b>清空重置后，保管器里的全部旧记录会被永久删除、无法恢复</b>（主密码忘了本就解不开）。' +
      '重置后需要重新设置主密码，记录要一条条重新录。确定要清空的话，输入云盘登录密码确认。</div>' +
      '<div class="ep-title">输入云盘登录密码确认清空</div>' +
      '<input id="vt-reset-pw" type="password" placeholder="云盘登录密码（不是主密码）" autocomplete="current-password">' +
      '<div class="item-acts"><button type="button" class="tool-btn" id="vt-reset-cancel">取消</button>' +
      '<button type="button" class="tool-btn" id="vt-reset-go" style="color:var(--danger,#dc2626)">清空全部记录并重置</button></div></div>';
    document.getElementById('vt-unlock').addEventListener('click', vaultUnlock);
    document.getElementById('vt-reset-open').addEventListener('click', function () {
      document.getElementById('vt-reset-panel').classList.add('open');
      document.getElementById('vt-reset-pw').focus();
    });
    document.getElementById('vt-reset-cancel').addEventListener('click', function () {
      document.getElementById('vt-reset-panel').classList.remove('open');
      document.getElementById('vt-reset-pw').value = '';
    });
    document.getElementById('vt-reset-go').addEventListener('click', vaultReset);
    document.getElementById('vt-pw').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') vaultUnlock();
    });
    return;
  }
  box.innerHTML =
    '<div class="tool-bar">' +
    '<button type="button" class="tool-btn primary" id="vt-add">＋ 新增记录</button>' +
    '<a class="tool-btn" href="/vault/export" style="text-decoration:none">📤 导出加密备份</a>' +
    '<label class="tool-btn" for="in-vault-import">📥 导入备份</label>' +
    '<button type="button" class="tool-btn" id="vt-lock">🔒 锁定</button></div>' +
    '<input id="in-vault-import" class="hidden-file" type="file" accept=".json,application/json">' +
    '<input class="search-in" id="vt-search" type="search" placeholder="搜索标题 / 账号">' +
    '<div class="edit-panel" id="vt-panel">' +
    '<div class="ep-title" id="vt-panel-title">新增记录</div>' +
    '<input id="vt-title" placeholder="标题（如：工商银行、微信、邮箱）">' +
    '<input id="vt-user" placeholder="账号 / 用户名" autocomplete="off">' +
    '<input id="vt-pass" placeholder="密码" autocomplete="off">' +
    '<div class="item-acts" style="margin:0 0 10px"><button type="button" class="mini-btn" id="vt-gen">🎲 生成强密码</button></div>' +
    '<input id="vt-url" placeholder="网址（可选）" inputmode="url">' +
    '<textarea id="vt-note" rows="2" placeholder="备注（可选）"></textarea>' +
    '<div class="item-acts"><button type="button" class="tool-btn primary" id="vt-save">加密保存</button>' +
    '<button type="button" class="tool-btn" id="vt-cancel">取消</button></div></div>' +
    '<div id="vt-list"></div>';
  document.getElementById('vt-lock').addEventListener('click', vaultLock);
  document.getElementById('vt-add').addEventListener('click', function () { vtOpenPanel(null); });
  document.getElementById('vt-cancel').addEventListener('click', function () {
    document.getElementById('vt-panel').classList.remove('open');
  });
  document.getElementById('vt-save').addEventListener('click', vaultSave);
  document.getElementById('vt-gen').addEventListener('click', function () {
    var chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789!@#$%';
    var buf = crypto.getRandomValues(new Uint8Array(18));
    var pw = '';
    for (var i = 0; i < buf.length; i++) pw += chars[buf[i] % chars.length];
    document.getElementById('vt-pass').value = pw;
    toast('已生成，记得保存记录');
  });
  document.getElementById('vt-search').addEventListener('input', renderVaultList);
  bindVaultImport();
  renderVaultList();
}
function renderVaultList() {
  var kw = (document.getElementById('vt-search').value || '').trim().toLowerCase();
  var list = vaultItems.filter(function (it) {
    return !kw || (it.title + ' ' + it.username).toLowerCase().indexOf(kw) >= 0;
  });
  var box = document.getElementById('vt-list');
  if (!vaultItems.length) {
    box.innerHTML = '<div class="info-card">还没有记录，点「新增记录」把重要账号密码存进来。</div>';
    return;
  }
  if (!list.length) { box.innerHTML = '<div class="info-card">没有匹配的记录。</div>'; return; }
  box.innerHTML = list.map(function (it) {
    var shown = !!vaultShown[it.id];
    var lines = '';
    if (it.username) lines += '👤 ' + esc(it.username) + '<br>';
    lines += '🔑 ' + (shown ? esc(it.password) : '••••••••') + '<br>';
    if (it.url) lines += '🌐 ' + esc(it.url) + '<br>';
    if (it.note) lines += '📝 ' + esc(it.note) + '<br>';
    return '<div class="item-card"><div class="it-name">' + esc(it.title || '（无标题）') + '</div>' +
      '<div class="it-sub">' + lines + '</div>' +
      '<div class="item-acts">' +
      '<button type="button" class="mini-btn" data-vt-copy="' + it.id + '">复制密码</button>' +
      '<button type="button" class="mini-btn" data-vt-show="' + it.id + '">' + (shown ? '隐藏' : '显示') + '</button>' +
      '<button type="button" class="mini-btn" data-vt-edit="' + it.id + '">编辑</button>' +
      '<button type="button" class="mini-btn danger" data-vt-del="' + it.id + '">删除</button>' +
      '</div></div>';
  }).join('');
  box.querySelectorAll('[data-vt-copy]').forEach(function (btn) {
    btn.addEventListener('click', async function () {
      var it = vaultItems.find(function (x) { return x.id === btn.dataset.vtCopy; });
      if (!it) return;
      try { await navigator.clipboard.writeText(it.password); toast('密码已复制'); }
      catch (e) { toast('复制失败，点显示后手动复制'); }
    });
  });
  box.querySelectorAll('[data-vt-show]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      vaultShown[btn.dataset.vtShow] = !vaultShown[btn.dataset.vtShow];
      renderVaultList();
    });
  });
  box.querySelectorAll('[data-vt-edit]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var it = vaultItems.find(function (x) { return x.id === btn.dataset.vtEdit; });
      if (it) vtOpenPanel(it);
    });
  });
  box.querySelectorAll('[data-vt-del]').forEach(function (btn) {
    btn.addEventListener('click', async function () {
      var it = vaultItems.find(function (x) { return x.id === btn.dataset.vtDel; });
      if (!confirm('删除记录「' + (it ? it.title : '') + '」？')) return;
      try {
        var r = await fetch('/vault/delete', {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ id: btn.dataset.vtDel })
        });
        if (!r.ok) throw new Error('del');
        vaultItems = vaultItems.filter(function (x) { return x.id !== btn.dataset.vtDel; });
        renderVaultList();
        toast('已删除');
      } catch (e) { toast('删除失败，稍后再试'); }
    });
  });
}
function vtOpenPanel(it) {
  vaultEditId = it ? it.id : '';
  document.getElementById('vt-panel-title').textContent = it ? '编辑记录' : '新增记录';
  document.getElementById('vt-title').value = it ? it.title : '';
  document.getElementById('vt-user').value = it ? it.username : '';
  document.getElementById('vt-pass').value = it ? it.password : '';
  document.getElementById('vt-url').value = it ? it.url : '';
  document.getElementById('vt-note').value = it ? it.note : '';
  document.getElementById('vt-panel').classList.add('open');
  document.getElementById('vt-panel').scrollIntoView({ behavior: 'smooth', block: 'center' });
}
async function vaultSetup() {
  var p1 = document.getElementById('vt-new1').value;
  var p2 = document.getElementById('vt-new2').value;
  if (p1.length < 8) { toast('主密码至少 8 位'); return; }
  if (p1 !== p2) { toast('两次输入不一致'); return; }
  try {
    var salt = b64(crypto.getRandomValues(new Uint8Array(16)));
    var key = await vaultDerive(p1, salt, VAULT_ITER);
    var check = await vaultEncrypt(key, { check: 'vault-check-v1' });
    var r = await fetch('/vault/setup', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ salt: salt, iterations: VAULT_ITER, checkIv: check.iv, checkCt: check.ct })
    });
    var j = await r.json();
    if (!r.ok) throw new Error(j.error || 'setup');
    vaultMeta = { exists: true, salt: salt, iterations: VAULT_ITER, checkIv: check.iv, checkCt: check.ct };
    vaultKey = key; vaultItems = [];
    renderVault();
    toast('保管器已创建，记住你的主密码');
  } catch (e) { toast('创建失败，稍后再试'); }
}
async function vaultReset() {
  var pw = document.getElementById('vt-reset-pw').value;
  if (!pw) { toast('先输入云盘登录密码'); return; }
  if (!confirm('最后确认：清空保管器全部旧记录？\\n删除后无法恢复，只能重新设置主密码、重新录入。')) return;
  try {
    var r = await fetch('/vault/reset', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: pw })
    });
    var j = await r.json().catch(function () { return {}; });
    if (!r.ok) throw new Error(j.error || '重置失败，稍后再试');
    vaultKey = null; vaultItems = []; vaultShown = {}; vaultEditId = ''; vaultMeta = null;
    toast('保管器已清空，请设置新的主密码');
    await initVault();
  } catch (e) { toast(e.message); }
}
async function vaultUnlock() {
  var pw = document.getElementById('vt-pw').value;
  if (!pw) { toast('请输入主密码'); return; }
  try {
    var key = await vaultDerive(pw, vaultMeta.salt, vaultMeta.iterations);
    var check = await vaultDecrypt(key, vaultMeta.checkIv, vaultMeta.checkCt);
    if (!check || check.check !== 'vault-check-v1') throw new Error('bad');
    var r = await fetch('/vault/list');
    var j = await r.json();
    var items = [];
    for (var i = 0; i < (j.items || []).length; i++) {
      var row = j.items[i];
      var data = await vaultDecrypt(key, row.iv, row.ciphertext);
      items.push({ id: row.id, title: data.title || '', username: data.username || '',
        password: data.password || '', url: data.url || '', note: data.note || '' });
    }
    vaultKey = key; vaultItems = items;
    renderVault();
    toast('已解锁，共 ' + items.length + ' 条记录');
  } catch (e) { toast('主密码不对，再试一次'); }
}
async function vaultSave() {
  var data = {
    title: document.getElementById('vt-title').value.trim(),
    username: document.getElementById('vt-user').value.trim(),
    password: document.getElementById('vt-pass').value,
    url: document.getElementById('vt-url').value.trim(),
    note: document.getElementById('vt-note').value.trim()
  };
  if (!data.title) { toast('标题不能为空'); return; }
  try {
    var enc = await vaultEncrypt(vaultKey, data);
    var r = await fetch('/vault/save', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: vaultEditId || undefined, iv: enc.iv, ciphertext: enc.ct })
    });
    var j = await r.json();
    if (!r.ok) throw new Error(j.error || 'save');
    var item = Object.assign({ id: j.id }, data);
    if (vaultEditId) {
      vaultItems = vaultItems.map(function (x) { return x.id === vaultEditId ? item : x; });
    } else { vaultItems.unshift(item); }
    document.getElementById('vt-panel').classList.remove('open');
    renderVaultList();
    toast('已加密保存');
  } catch (e) { toast('保存失败，稍后再试'); }
}
function bindVaultImport() {
  var input = document.getElementById('in-vault-import');
  if (!input) return;
  input.addEventListener('change', async function (e) {
    var file = e.target.files && e.target.files[0];
    e.target.value = '';
    if (!file) return;
    try {
      var data = JSON.parse(await file.text());
      if (!data || !data.meta || !Array.isArray(data.items)) { toast('这不是保管器备份文件'); return; }
      if (!confirm('导入备份会覆盖当前保管器的全部记录（共 ' + data.items.length + ' 条），主密码也将变成备份文件的主密码。确定继续？')) return;
      var r = await fetch('/vault/import', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify(data)
      });
      var j = await r.json();
      if (!r.ok) throw new Error(j.error || 'import');
      vaultKey = null; vaultItems = []; vaultMeta = null;
      await initVault();
      toast('备份已导入，用备份的主密码解锁');
    } catch (err) { toast('导入失败，确认文件完整'); }
  });
}


// ---------- 备份与恢复（浏览器端加密，服务器不见备份密码） ----------
var bkPayload = null; // 解密后的备份内容，只在内存，预览后确认才写入
async function bkPost(path, body) {
  var r = await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  var j = await r.json().catch(function () { return {}; });
  if (!r.ok) throw new Error(j.error || '操作失败，稍后再试');
  return j;
}
document.getElementById('bk-export').addEventListener('click', async function () {
  var loginPw = document.getElementById('bk-login-pw').value;
  var pw1 = document.getElementById('bk-pw1').value;
  var pw2 = document.getElementById('bk-pw2').value;
  if (!loginPw) { toast('先输入云盘登录密码确认'); return; }
  if (pw1.length < 8) { toast('备份密码至少 8 位'); return; }
  if (pw1 !== pw2) { toast('两次备份密码不一致'); return; }
  if (pw1 === loginPw) { toast('备份密码不要和登录密码相同'); return; }
  try {
    toast('正在生成备份包…');
    var payload = await bkPost('/backup/export', { password: loginPw });
    var salt = b64(crypto.getRandomValues(new Uint8Array(16)));
    var key = await vaultDerive(pw1, salt, VAULT_ITER);
    var enc = await vaultEncrypt(key, payload);
    var envelope = { app: 'prisma-drive-backup', version: 1, exportedAt: payload.exportedAt,
      kdf: { salt: salt, iterations: VAULT_ITER }, iv: enc.iv, ct: enc.ct };
    var blob = new Blob([JSON.stringify(envelope, null, 2)], { type: 'application/json' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'drive-backup-' + new Date().toISOString().slice(0, 10) + '.json';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 5000);
    document.getElementById('bk-login-pw').value = '';
    document.getElementById('bk-pw1').value = '';
    document.getElementById('bk-pw2').value = '';
    toast('备份包已导出，存到坚果云或电脑，并记牢备份密码');
  } catch (e) { toast(e.message || '导出失败'); }
});
document.getElementById('in-backup').addEventListener('change', function (e) {
  var f = e.target.files && e.target.files[0];
  document.getElementById('bk-file-name').textContent = f ? ('已选：' + f.name) : '';
  bkPayload = null;
  document.getElementById('bk-preview-box').innerHTML = '';
  document.getElementById('bk-restore').style.display = 'none';
  document.getElementById('bk-restore-login-pw').style.display = 'none';
});
document.getElementById('bk-preview').addEventListener('click', async function () {
  var input = document.getElementById('in-backup');
  var file = input.files && input.files[0];
  var pw = document.getElementById('bk-restore-pw').value;
  if (!file) { toast('先选择备份文件'); return; }
  if (!pw) { toast('输入备份密码'); return; }
  try {
    var env = JSON.parse(await file.text());
    if (!env || env.app !== 'prisma-drive-backup' || !env.kdf || !env.iv || !env.ct) {
      toast('这不是云盘备份包'); return;
    }
    var key = await vaultDerive(pw, env.kdf.salt, env.kdf.iterations);
    var payload;
    try { payload = await vaultDecrypt(key, env.iv, env.ct); }
    catch (e) { toast('备份密码不对，或文件已损坏'); return; }
    bkPayload = payload;
    var j = await bkPost('/backup/preview', { backup: payload });
    var lines = ['<div class="info-card"><b>恢复预览（还没写入）</b><br>' +
      '备份日期：' + String(payload.exportedAt || '').slice(0, 10) + '<br>' +
      '文件夹 ' + j.folders.total + ' 个（新建 ' + j.folders.create + '，已有 ' + j.folders.existing + '）<br>' +
      '文件清单 ' + j.files.total + ' 个（现有文件可恢复标签/收藏/位置 ' + j.files.matched + '，本体不在云盘将跳过 ' + j.files.missing + '）<br>' +
      '标签 ' + j.tags + ' 个 · 收藏 ' + j.favs + ' 个<br>' +
      '联系人 ' + j.contacts.total + ' 位（新增 ' + j.contacts.add + '，重复跳过 ' + j.contacts.skip + '）<br>' +
      '保管器记录 ' + j.vault.total + ' 条（' + j.vault.note + '）'];
    if (j.warnings && j.warnings.length) lines.push('<br>⚠️ ' + j.warnings.join('<br>⚠️ '));
    lines.push('<br>不会删除或覆盖现有文件本体。</div>');
    document.getElementById('bk-preview-box').innerHTML = lines.join('');
    document.getElementById('bk-restore').style.display = '';
    document.getElementById('bk-restore-login-pw').style.display = '';
  } catch (e) { toast(e.message || '预览失败，确认文件完整'); }
});
document.getElementById('bk-restore').addEventListener('click', async function () {
  if (!bkPayload) { toast('先解密预览'); return; }
  var loginPw = document.getElementById('bk-restore-login-pw').value;
  if (!loginPw) { toast('输入云盘登录密码确认写入'); return; }
  if (!confirm('按预览结果恢复写入？不会删除或覆盖现有文件本体。')) return;
  try {
    var j = await bkPost('/backup/restore', { password: loginPw, backup: bkPayload });
    bkPayload = null;
    document.getElementById('bk-preview-box').innerHTML = '';
    document.getElementById('bk-restore').style.display = 'none';
    document.getElementById('bk-restore-login-pw').style.display = 'none';
    document.getElementById('bk-restore-login-pw').value = '';
    document.getElementById('bk-restore-pw').value = '';
    toast('恢复完成：新建文件夹 ' + j.foldersCreated + '，恢复文件元数据 ' + j.filesRestored +
      '，新增联系人 ' + j.contactsAdded + '，保管器 ' + j.vaultNote + '。刷新页面查看');
  } catch (e) { toast(e.message || '恢复失败'); }
});

// ---------- 底部导航 / 页面切换 ----------
function showView(v) {
  currentView = v;
  ['home', 'drive', 'media', 'menu', 'trash', 'contacts', 'vault', 'cat', 'dedupe'].forEach(function (x) {
    document.getElementById('view-' + x).classList.toggle('on', x === v);
  });
  var navKey = (v === 'trash' || v === 'contacts' || v === 'vault' || v === 'dedupe') ? 'menu' : (v === 'cat' ? 'home' : v);
  document.querySelectorAll('.nav-item').forEach(function (n) {
    n.classList.toggle('on', n.dataset.nav === navKey);
  });
  window.scrollTo(0, 0);
  if (v === 'contacts') loadContacts();
  if (v === 'vault') initVault();
}
document.querySelectorAll('.nav-item').forEach(function (n) {
  n.addEventListener('click', function () { showView(n.dataset.nav); });
});
document.addEventListener('click', function (e) {
  var go = e.target.closest('[data-goto]');
  if (go) { showView(go.dataset.goto); return; }
  if (e.target.closest('[data-goto-fav]')) openList('fav', '', '⭐ 收藏');
});

// ---------- 悬浮 + 按钮与上传菜单 ----------
var fab = document.getElementById('fab');
var sheet = document.getElementById('sheet');
var sheetMask = document.getElementById('sheet-mask');
function setSheet(open) {
  sheet.classList.toggle('open', open);
  sheetMask.classList.toggle('open', open);
  fab.classList.toggle('open', open);
}
fab.addEventListener('click', function () { setSheet(!sheet.classList.contains('open')); });
sheetMask.addEventListener('click', function () { setSheet(false); });
document.addEventListener('click', function (e) {
  var up = e.target.closest('[data-upload]');
  if (up) {
    // iOS 要求在用户手势内同步打开选择器：先 click，再关菜单
    document.getElementById('in-' + up.dataset.upload).click();
    setSheet(false);
    return;
  }
  if (e.target.closest('[data-close-sheet]')) {
    setTimeout(function () { setSheet(false); }, 350);
  }
});

// ---------- 可折叠卡片（菜单页卡片 + 主页标签/收藏，状态存 localStorage） ----------
(function initFolds() {
  var saved = {};
  try { saved = JSON.parse(localStorage.getItem('drive-folds') || '{}') || {}; } catch (e) {}
  document.querySelectorAll('[data-fold]').forEach(function (card) {
    var head = card.firstElementChild;
    if (!head) return;
    var body = document.createElement('div'); body.className = 'fold-body';
    var inner = document.createElement('div'); inner.className = 'fold-inner';
    body.appendChild(inner);
    var keep = [];
    Array.prototype.slice.call(card.children).forEach(function (ch, i) {
      if (i === 0) return;
      if (ch.hasAttribute('data-fold-keep')) keep.push(ch); else inner.appendChild(ch);
    });
    keep.forEach(function (ch) { card.appendChild(ch); });
    card.insertBefore(body, keep[0] || null);
    var key = card.dataset.fold;
    var open = key in saved ? !!saved[key] : card.dataset.foldDefault === 'open';
    card.classList.toggle('fold-open', open);
    head.setAttribute('role', 'button');
    head.setAttribute('aria-expanded', open ? 'true' : 'false');
    head.addEventListener('click', function (e) {
      if (e.target.closest('.more')) return; // 收藏「查看全部」不触发折叠
      var now = !card.classList.contains('fold-open');
      card.classList.toggle('fold-open', now);
      head.setAttribute('aria-expanded', now ? 'true' : 'false');
      saved[key] = now;
      try { localStorage.setItem('drive-folds', JSON.stringify(saved)); } catch (err) {}
    });
  });
})();

renderAll();
// 改密码结果提示在菜单页；上传刷新后回到刚才的页面
(function () {
  var banner = document.getElementById('banner');
  if (banner && banner.textContent.trim()) { showView('menu'); return; }
  try {
    var v = sessionStorage.getItem('drive-view');
    var fo = sessionStorage.getItem('drive-folder');
    sessionStorage.removeItem('drive-view');
    sessionStorage.removeItem('drive-folder');
    if (fo === '__uncat__' || (fo && folderById(fo))) { currentFolder = fo; renderAll(); }
    if (v && v !== 'home') showView(v);
  } catch (e) {}
})();
</script>
${THEME_WIRE}
</body>
</html>`;
  return new Response(html, {
    headers: { ...SEC_HEADERS, "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  });
}

// iPhone 的 HEVC .mov / HEIC 照片 type 经常为空，按扩展名补 mime，别拒绝
function mimeOf(name: string, type?: string | null): string {
  if (type && type !== "application/octet-stream") return type;
  const ext = extOf(name); // 无后缀时为 ''，不再把整名当扩展名
  const map: Record<string, string> = {
    mov: "video/quicktime", mp4: "video/mp4", m4v: "video/x-m4v", mkv: "video/x-matroska",
    webm: "video/webm", avi: "video/x-msvideo", heic: "image/heic", heif: "image/heif",
    jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", gif: "image/gif",
    webp: "image/webp", avif: "image/avif", mp3: "audio/mpeg", m4a: "audio/mp4",
    wav: "audio/wav", pdf: "application/pdf",
    txt: "text/plain", md: "text/plain", log: "text/plain", csv: "text/csv", json: "text/plain",
    zip: "application/zip",
    docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  };
  return map[ext] || "application/octet-stream";
}

// ---------- 上传 ----------
async function handleUpload(req: Request): Promise<Response> {
  // 前端把文件本身作为请求体发过来，文件名/类型放在请求头里。
  // 服务端流式转发到桶存储，不把整个文件读进内存；转发时数着字节，超上限就中断。
  const rawName = req.headers.get("x-file-name");
  if (!rawName || !req.body) return Response.json({ error: "没有收到文件" }, { status: 400 });
  const name = decodeURIComponent(rawName).slice(0, 255);
  const mime = mimeOf(name, req.headers.get("x-file-type"));
  const target = await resolveTargetFolder(req, req.headers.get("x-folder"));
  if ("error" in target) return Response.json({ error: target.error }, { status: target.status });
  const storage = req.headers.get("x-storage") === "blomp" ? "blomp" : "local";
  const encMeta = parseEncMeta(req.headers.get("x-enc-meta") ? decodeURIComponent(req.headers.get("x-enc-meta")!) : null);
  const origSize = Number(req.headers.get("x-orig-size") || 0);
  const blompCfg = storage === "blomp" ? await loadBlompCfg() : null;
  if (storage === "blomp" && !blompCfg) return Response.json({ error: "Blomp 仓库还没配置，先到菜单→存储仓库填写" }, { status: 400 });
  const declared = Number(req.headers.get("content-length") || 0);
  const cap = storage === "blomp" ? BLOMP_MAX : MAX_FILE_SIZE;
  if (declared > cap) return Response.json({ error: `文件超过 ${fmtSize(cap)} 上限` }, { status: 413 });
  const id = newId();
  let size = 0;
  let tooLarge = false;
  const counter = new TransformStream({
    transform(chunk, controller) {
      size += chunk.byteLength;
      if (size > cap) {
        tooLarge = true;
        throw new Error("too-large");
      }
      controller.enqueue(chunk);
    },
  });
  try {
    const putUrl = blompCfg ? blompPresign(blompCfg, "PUT", id) : s3.presign(id, { method: "PUT", expiresIn: 3600 });
    const res = await fetch(putUrl, {
      method: "PUT",
      body: req.body.pipeThrough(counter),
      headers: declared > 0 ? { "content-length": String(declared) } : undefined,
      // @ts-ignore 流式请求体需要 duplex
      duplex: "half",
    });
    if (!res.ok) throw new Error("bucket PUT failed: " + res.status);
  } catch (e) {
    try { if (blompCfg) await blompDelete(id); else await s3.delete(id); } catch {}
    if (tooLarge) return Response.json({ error: `文件超过 ${fmtSize(cap)} 上限` }, { status: 413 });
    throw e;
  }
  const exists = blompCfg ? (await blompHead(blompCfg, id)).ok : await s3.file(id).exists();
  if (!exists) return Response.json({ error: "文件保存失败，请重试" }, { status: 500 });
  const metaSize = encMeta && origSize > 0 ? origSize : size;
  await sql`INSERT INTO file_meta (id, name, mime, size, folder, storage, enc_meta)
    VALUES (${id}, ${name}, ${mime}, ${metaSize}, ${target.folder}, ${storage}, ${encMeta})`;
  if (!encMeta) await sniffAfterUpload(id, name, mime, null, storage);
  return Response.json({ id });
}

// 直传桶：浏览器先向服务器要一张临时通行证（预签名链接），再把文件直接传进桶，
// 不经过服务器转发，绕开平台「60 秒内必须开始返回」的限制，大文件也能慢慢传完。
// 通行证只能登录后领取，且只对这一个新文件 id 有效、1 小时过期。
async function handleUploadUrl(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { name?: string; type?: string; size?: number; folder?: string; chunk?: boolean; storage?: string };
  const name = (body.name ?? "").trim();
  const size = Number(body.size ?? 0);
  if (!name || !(size >= 0)) return Response.json({ error: "缺少文件信息" }, { status: 400 });
  const target = await resolveTargetFolder(req, body.folder);
  if ("error" in target) return Response.json({ error: target.error }, { status: target.status });
  const storage = body.storage === "blomp" && !body.chunk ? "blomp" : "local";
  const cap = storage === "blomp" ? BLOMP_MAX : MAX_FILE_SIZE;
  if (size > cap) return Response.json({ error: `文件太大了，单个文件上限 ${fmtSize(cap)}` }, { status: 413 });
  const blompCfg = storage === "blomp" ? await loadBlompCfg() : null;
  if (storage === "blomp" && !blompCfg) return Response.json({ error: "Blomp 仓库还没配置，先到菜单→存储仓库填写" }, { status: 400 });
  // 分片的 key 带 chunk 前缀，清理孤儿分片时只认这个前缀，碰不到普通文件
  const id = body.chunk ? "chunk" + newId() : newId();
  const url = blompCfg ? blompPresign(blompCfg, "PUT", id) : s3.presign(id, { method: "PUT", expiresIn: 3600 });
  return Response.json({ id, url, storage });
}

// 分片全部传完后登记为一个文件条目：逐片核对桶里真实大小，总和必须等于原文件大小
const MAX_PARTS = 100; // 100 片 × 200MB ≈ 20GB 上限
async function handleCompleteChunked(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as {
    name?: string; type?: string; size?: number; folder?: string; parts?: unknown;
  };
  const name = (body.name ?? "").trim().slice(0, 255);
  const size = Number(body.size ?? 0);
  if (!name || !(size > 0) || !Array.isArray(body.parts) || body.parts.length < 2 || body.parts.length > MAX_PARTS)
    return Response.json({ error: "缺少文件信息" }, { status: 400 });
  const target = await resolveTargetFolder(req, body.folder);
  if ("error" in target) return Response.json({ error: target.error }, { status: target.status });
  // 逐片核对桶里真实大小（并行查，片多时也不拖到前端超时）
  const checked = await Promise.all(body.parts.map(async (raw): Promise<PartInfo | string> => {
    const o = (raw ?? {}) as Record<string, unknown>;
    const key = String(o.key ?? "");
    if (!PART_KEY_RE.test(key)) return "分片信息不对";
    const obj = s3.file(key);
    if (!(await obj.exists())) return "有分片还没传完，请重试";
    const real = obj.size > 0 ? obj.size : Number(o.size ?? 0);
    if (!(real > 0) || real > MAX_FILE_SIZE) return "分片大小不对";
    return { key, size: real };
  }));
  const parts: PartInfo[] = [];
  let sum = 0;
  for (const c of checked) {
    if (typeof c === "string") return Response.json({ error: c }, { status: 400 });
    parts.push(c);
    sum += c.size;
  }
  if (new Set(parts.map((p) => p.key)).size !== parts.length)
    return Response.json({ error: "分片信息不对" }, { status: 400 });
  if (sum !== size) return Response.json({ error: "分片总大小和原文件对不上，请重新上传" }, { status: 400 });
  const id = newId();
  await sql`
    INSERT INTO file_meta (id, name, mime, size, folder, parts)
    VALUES (${id}, ${name}, ${mimeOf(name, body.type)}, ${size}, ${target.folder}, ${JSON.stringify(parts)})
  `;
  await sniffAfterUpload(id, name, mimeOf(name, body.type), JSON.stringify(parts));
  return Response.json({ id });
}

// 上传中途失败/取消：清理已传分片。只删 chunk 前缀、且没被任何文件条目引用的对象
async function handleChunkCleanup(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { keys?: unknown };
  if (!Array.isArray(body.keys)) return Response.json({ error: "格式不对" }, { status: 400 });
  const keys = body.keys.map((k) => String(k)).filter((k) => PART_KEY_RE.test(k)).slice(0, MAX_PARTS);
  if (!keys.length) return Response.json({ ok: true, removed: 0 });
  const rows = (await sql`SELECT parts FROM file_meta WHERE parts IS NOT NULL`) as { parts: string }[];
  const referenced = new Set<string>();
  for (const r of rows) for (const p of parseParts(r.parts) ?? []) referenced.add(p.key);
  let removed = 0;
  for (const k of keys) {
    if (referenced.has(k)) continue;
    try { await s3.delete(k); removed++; } catch {}
  }
  return Response.json({ ok: true, removed });
}

// 分片下载直链：浏览器逐片拉取拼接保存（上锁文件夹未解锁同样拒绝）
async function handleParts(id: string, req: Request): Promise<Response> {
  if (!ID_RE.test(id)) return Response.json({ error: "文件不存在" }, { status: 404 });
  if (await fileLockedFor(req, id)) return Response.json({ error: "这个文件在上锁文件夹里，先解锁再下载" }, { status: 403 });
  const rows = (await sql`SELECT name, mime, size, parts FROM file_meta WHERE id = ${id}`) as {
    name: string; mime: string; size: number; parts: string | null;
  }[];
  if (!rows.length) return Response.json({ error: "文件不存在" }, { status: 404 });
  const parts = parseParts(rows[0]!.parts);
  if (!parts) return Response.json({ error: "不是分片文件" }, { status: 400 });
  return Response.json({
    name: rows[0]!.name, mime: rows[0]!.mime, size: Number(rows[0]!.size),
    parts: parts.map((p) => ({ size: p.size, url: s3.presign(p.key, { method: "GET", expiresIn: 3600 }) })),
  });
}


// Blomp 大文件 multipart：单次 PUT 超约 1GB 易被拒/中断，改 16MB 分片直传+重试。
// ETag 不依赖浏览器 CORS 暴露，服务端 ListParts 取回再 Complete。
function xmlTag(xml: string, tag: string): string {
  const m = xml.match(new RegExp("<" + tag + ">([\\s\\S]*?)</" + tag + ">"));
  return m ? m[1]!.replace(/&quot;/g,'"').replace(/&amp;/g,"&").replace(/&lt;/g,"<").replace(/&gt;/g,">") : "";
}
async function handleBlompMpStart(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { name?: string; size?: number; folder?: string };
  const name = (body.name ?? "").trim(); const size = Number(body.size ?? 0);
  if (!name || !(size > 0)) return Response.json({ error: "缺少文件信息" }, { status: 400 });
  if (size > BLOMP_MAX) return Response.json({ error: `文件太大了，单个文件上限 ${fmtSize(BLOMP_MAX)}` }, { status: 413 });
  const target = await resolveTargetFolder(req, body.folder);
  if ("error" in target) return Response.json({ error: target.error }, { status: target.status });
  const cfg = await loadBlompCfg();
  if (!cfg) return Response.json({ error: "Blomp 仓库还没配置，先到菜单→存储仓库填写" }, { status: 400 });
  const id = newId();
  const r = await blompFetch(cfg, "POST", id, { query: { uploads: "" } });
  const xml = await r.text().catch(() => "");
  const uploadId = xmlTag(xml, "UploadId");
  if (!r.ok || !uploadId) return Response.json({ error: "Blomp 没接受分片上传（" + r.status + "），稍后重试" }, { status: 502 });
  return Response.json({ id, uploadId });
}
async function handleBlompMpPartUrl(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { id?: string; uploadId?: string; partNumber?: number };
  const id = String(body.id ?? ""); const uploadId = String(body.uploadId ?? ""); const partNumber = Number(body.partNumber ?? 0);
  if (!ID_RE.test(id) || !uploadId || !(partNumber >= 1 && partNumber <= 10000))
    return Response.json({ error: "分片信息不对" }, { status: 400 });
  const cfg = await loadBlompCfg();
  if (!cfg) return Response.json({ error: "Blomp 仓库还没配置" }, { status: 400 });
  return Response.json({ url: blompPresign(cfg, "PUT", id, 3600, { partNumber: String(partNumber), uploadId }) });
}
async function handleBlompMpPart(req: Request): Promise<Response> {
  // Blomp 端点无 CORS 头，浏览器直传分片会被预检拦下；分片改经本服务端流式转发（8MB/片，单请求短）
  const u = new URL(req.url);
  const id = u.searchParams.get("id") ?? ""; const uploadId = u.searchParams.get("uploadId") ?? "";
  const partNumber = Number(u.searchParams.get("partNumber") ?? 0);
  if (!ID_RE.test(id) || !uploadId || !(partNumber >= 1 && partNumber <= 10000) || !req.body)
    return Response.json({ error: "分片信息不对" }, { status: 400 });
  const declared = Number(req.headers.get("content-length") || 0);
  if (!(declared > 0) || declared > 32 * 1024 * 1024)
    return Response.json({ error: "分片大小不对" }, { status: 400 });
  const cfg = await loadBlompCfg();
  if (!cfg) return Response.json({ error: "Blomp 仓库还没配置" }, { status: 400 });
  let size = 0;
  const counter = new TransformStream({ transform(chunk, controller) {
    size += chunk.byteLength; if (size > declared) throw new Error("too-large"); controller.enqueue(chunk);
  }});
  const r = await blompFetch(cfg, "PUT", id, {
    query: { partNumber: String(partNumber), uploadId },
    body: req.body.pipeThrough(counter),
    headers: { "content-length": String(declared) },
  });
  if (!r.ok) { const t = await r.text().catch(() => "");
    return Response.json({ error: "Blomp 没收下这一片（" + r.status + "），自动重试中" }, { status: 502 }); }
  return Response.json({ ok: true, etag: r.headers.get("etag") || "", size });
}
async function handleBlompMpAbort(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { id?: string; uploadId?: string };
  const cfg = await loadBlompCfg();
  if (cfg && ID_RE.test(String(body.id ?? "")) && body.uploadId) {
    try { await blompFetch(cfg, "DELETE", String(body.id), { query: { uploadId: String(body.uploadId) } }); } catch {}
  }
  return Response.json({ ok: true });
}
async function handleBlompMpComplete(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { id?: string; uploadId?: string; name?: string; type?: string; size?: number; folder?: string; encMeta?: unknown; partCount?: number };
  const id = String(body.id ?? ""); const uploadId = String(body.uploadId ?? "");
  const name = (body.name ?? "").trim().slice(0, 255); const size = Number(body.size ?? 0);
  if (!ID_RE.test(id) || !uploadId || !name || !(size > 0)) return Response.json({ error: "缺少文件信息" }, { status: 400 });
  const target = await resolveTargetFolder(req, body.folder);
  if ("error" in target) return Response.json({ error: target.error }, { status: target.status });
  const cfg = await loadBlompCfg();
  if (!cfg) return Response.json({ error: "Blomp 仓库还没配置" }, { status: 400 });
  // ListParts 取 ETag（分页标记续查）
  const parts: { n: number; etag: string; size: number }[] = [];
  let marker = "";
  for (let page = 0; page < 20; page++) {
    const q: Record<string,string> = { uploadId };
    if (marker) q["part-number-marker"] = marker;
    const r = await blompFetch(cfg, "GET", id, { query: q });
    const xml = await r.text().catch(() => "");
    if (!r.ok) return Response.json({ error: "核对分片失败（" + r.status + "），请重试上传" }, { status: 502 });
    for (const m of xml.matchAll(/<Part>([\s\S]*?)<\/Part>/g)) {
      parts.push({ n: Number(xmlTag(m[1]!, "PartNumber")), etag: xmlTag(m[1]!, "ETag"), size: Number(xmlTag(m[1]!, "Size")) });
    }
    if (!/<IsTruncated>true<\/IsTruncated>/.test(xml)) break;
    marker = xmlTag(xml, "NextPartNumberMarker");
    if (!marker) break;
  }
  parts.sort((a, b) => a.n - b.n);
  const encMeta = parseEncMeta(body.encMeta);
  const sum = parts.reduce((a, x) => a + x.size, 0);
  if (!parts.length || (body.partCount && parts.length !== Number(body.partCount)) || (!encMeta && sum !== size)) {
    return Response.json({ error: "有分片没传完，请重新上传" }, { status: 400 });
  }
  const esc = (x: string) => x.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
  const xmlBody = "<CompleteMultipartUpload>" + parts.map((x) =>
    `<Part><PartNumber>${x.n}</PartNumber><ETag>${esc(x.etag)}</ETag></Part>`).join("") + "</CompleteMultipartUpload>";
  const r = await blompFetch(cfg, "POST", id, { query: { uploadId }, body: xmlBody,
    headers: { "content-type": "application/xml" } });
  const respXml = await r.text().catch(() => "");
  if (!r.ok || /<Error>/.test(respXml)) return Response.json({ error: "Blomp 合并分片失败，请重试上传" }, { status: 502 });
  const head = await blompHead(cfg, id);
  if (!head.ok) return Response.json({ error: "文件合并后核对失败，请重试上传" }, { status: 502 });
  const metaSize = encMeta ? size : (head.size > 0 ? head.size : size);
  const rows = (await sql`
    INSERT INTO file_meta (id, name, mime, size, folder, storage, enc_meta)
    VALUES (${id}, ${name}, ${mimeOf(name, body.type)}, ${metaSize}, ${target.folder}, ${"blomp"}, ${encMeta})
    ON CONFLICT (id) DO NOTHING RETURNING id`) as { id: string }[];
  if (!rows.length) return Response.json({ error: "文件已登记" }, { status: 409 });
  if (!encMeta) await sniffAfterUpload(id, name, mimeOf(name, body.type), null, "blomp");
  return Response.json({ id });
}

// 直传完成后浏览器回来登记：确认文件真的在桶里，再把信息写进数据库
async function handleComplete(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { id?: string; name?: string; type?: string; size?: number; folder?: string; storage?: string; encMeta?: unknown };
  const id = (body.id ?? "").trim();
  const name = (body.name ?? "").trim().slice(0, 255);
  if (!ID_RE.test(id) || !name) return Response.json({ error: "缺少文件信息" }, { status: 400 });
  const target = await resolveTargetFolder(req, body.folder);
  if ("error" in target) return Response.json({ error: target.error }, { status: target.status });
  const storage = body.storage === "blomp" ? "blomp" : "local";
  const encMeta = parseEncMeta(body.encMeta);
  const blompCfg = storage === "blomp" ? await loadBlompCfg() : null;
  if (storage === "blomp" && !blompCfg) return Response.json({ error: "Blomp 仓库还没配置" }, { status: 400 });
  let storedSize = 0;
  if (blompCfg) {
    const head = await blompHead(blompCfg, id);
    if (!head.ok) return Response.json({ error: "文件还没传完" }, { status: 400 });
    storedSize = head.size;
  } else {
    const obj = s3.file(id);
    if (!(await obj.exists())) return Response.json({ error: "文件还没传完" }, { status: 400 });
    storedSize = obj.size;
  }
  const cap = storage === "blomp" ? BLOMP_MAX : MAX_FILE_SIZE;
  if (storedSize > cap) {
    try { if (blompCfg) await blompDelete(id); else await s3.delete(id); } catch {}
    return Response.json({ error: `文件超过 ${fmtSize(cap)} 上限` }, { status: 413 });
  }
  const size = encMeta ? Number(body.size ?? 0) : (storedSize > 0 ? storedSize : Number(body.size ?? 0));
  if (!(size >= 0)) return Response.json({ error: "文件大小不对" }, { status: 400 });
  const rows = (await sql`
    INSERT INTO file_meta (id, name, mime, size, folder, storage, enc_meta)
    VALUES (${id}, ${name}, ${mimeOf(name, body.type)}, ${size}, ${target.folder}, ${storage}, ${encMeta})
    ON CONFLICT (id) DO NOTHING RETURNING id
  `) as { id: string }[];
  if (rows.length === 0) return Response.json({ error: "文件已登记" }, { status: 409 });
  if (!encMeta) await sniffAfterUpload(id, name, mimeOf(name, body.type), null, storage);
  return Response.json({ id });
}

// 分片文件下载：按 Range 把请求区间映射到各片，逐片流式输出，不把整文件读进内存
function chunkedDownload(
  f: { name: string; mime: string; size: number },
  parts: PartInfo[],
  req: Request,
): Response {
  const total = Number(f.size);
  let start = 0;
  let end = total - 1;
  let status = 200;
  const m = req.headers.get("range")?.match(/^bytes=(\d*)-(\d*)$/);
  if (m && total > 0) {
    start = m[1] ? Number(m[1]) : 0;
    end = m[2] ? Number(m[2]) : total - 1;
    if (m[1] === "" && m[2]) {
      start = Math.max(0, total - Number(m[2]));
      end = total - 1;
    }
    end = Math.min(end, total - 1);
    if (start > end || start >= total)
      return new Response(null, { status: 416, headers: { "content-range": `bytes */${total}` } });
    status = 206;
  }
  // 算出要读的片和片内区间
  const segments: { key: string; from: number; to: number }[] = [];
  let offset = 0;
  for (const p of parts) {
    const pStart = offset;
    const pEnd = offset + p.size - 1;
    offset += p.size;
    if (pEnd < start || pStart > end) continue;
    segments.push({ key: p.key, from: Math.max(start, pStart) - pStart, to: Math.min(end, pEnd) - pStart });
  }
  let segIdx = 0;
  let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        while (true) {
          if (!reader) {
            if (segIdx >= segments.length) { controller.close(); return; }
            const seg = segments[segIdx++]!;
            reader = s3.file(seg.key).slice(seg.from, seg.to + 1).stream().getReader();
          }
          const { done, value } = await reader.read();
          if (done) { reader = null; continue; }
          controller.enqueue(value);
          return;
        }
      } catch (e) {
        controller.error(e);
      }
    },
    async cancel() {
      try { await reader?.cancel(); } catch {}
    },
  });
  const headers: Record<string, string> = {
    ...SEC_HEADERS,
    "content-type": f.mime,
    "content-length": String(end - start + 1),
    "accept-ranges": "bytes",
    "content-disposition": `attachment; filename*=UTF-8''${encodeURIComponent(f.name)}`,
    "cache-control": "private, no-store",
  };
  if (status === 206) headers["content-range"] = `bytes ${start}-${end}/${total}`;
  return new Response(stream, { status, headers });
}

// ---------- 查看 / 下载（都必须登录，路由层已拦截） ----------
async function handleFile(id: string, req: Request, inline: boolean): Promise<Response> {
  if (!ID_RE.test(id)) return new Response("文件不存在", { status: 404 });
  // 上锁文件夹未解锁：直接猜链接查看/下载也拒绝（服务端校验）
  if (await fileLockedFor(req, id)) return new Response("这个文件在上锁文件夹里，先解锁再查看", { status: 403 });
  const rows = (await sql`SELECT name, mime, size, parts, storage, enc_meta FROM file_meta WHERE id = ${id}`) as {
    name: string;
    mime: string;
    size: number;
    parts: string | null;
    storage: string;
    enc_meta: string | null;
  }[];
  if (rows.length === 0) return new Response("文件不存在", { status: 404 });
  const f = rows[0]!;
  if (f.enc_meta && inline) return new Response("加密文件不能在线预览，请下载后输入密码解密", { status: 409 });
  if (f.storage === "blomp") {
    // Blomp 下载/预览走服务端代理：登录校验已过，Range 原样转发，流式回传，不暴露直链
    const cfg = await loadBlompCfg();
    if (!cfg) return new Response("Blomp 仓库配置已丢失，重新配置后才能取回文件", { status: 409 });
    const range = req.headers.get("range");
    const upstream = await blompFetch(cfg, req.method === "HEAD" ? "HEAD" : "GET", id, { range });
    if (!upstream.ok && upstream.status !== 206)
      return new Response("从 Blomp 取文件失败（" + upstream.status + "），稍后再试", { status: 502 });
    const headers: Record<string, string> = {
      ...SEC_HEADERS,
      "content-type": f.enc_meta ? "application/octet-stream" : f.mime,
      "accept-ranges": "bytes",
      "content-disposition": `${inline ? "inline" : "attachment"}; filename*=UTF-8''${encodeURIComponent(f.name)}`,
      "cache-control": inline ? "private, max-age=604800, immutable" : "private, no-store",
    };
    for (const h of ["content-length", "content-range"]) {
      const v = upstream.headers.get(h); if (v) headers[h] = v;
    }
    if (f.mime === "image/svg+xml" && !f.enc_meta) headers["content-security-policy"] = "sandbox";
    return new Response(req.method === "HEAD" ? null : upstream.body, { status: upstream.status, headers });
  }
  // 无后缀/octet-stream 文件先嗅探回写真实类型，内联预览才不会被浏览器当下载
  if (needsSniff(f.name, f.mime)) {
    try {
      const r = sniffBytes(await readFileHead({ id, parts: f.parts }));
      if (r.mime !== f.mime) {
        f.mime = r.mime;
        try { await sql`UPDATE file_meta SET mime = ${r.mime} WHERE id = ${id}`; } catch {}
      }
    } catch {}
  }
  const parts = parseParts(f.parts);
  if (parts) {
    // 分片大文件不在线播放/预览；下载时服务端按顺序流式拼接各片（浏览器拼接失败时的兜底，
    // 也是 iOS 上最稳的下法：系统下载管理器接管，不吃浏览器内存）
    if (inline) return new Response("大文件不支持在线播放，请下载后观看", { status: 409 });
    return chunkedDownload(f, parts, req);
  }
  const obj = s3.file(id);
  if (!(await obj.exists())) return new Response("文件不存在", { status: 404 });
  const total = Number(f.size);
  const disposition = `${inline ? "inline" : "attachment"}; filename*=UTF-8''${encodeURIComponent(f.name)}`;
  // 缩略图和大图会反复看：允许浏览器私有缓存（id 唯一、内容永不变），省下载流量
  const cache = inline ? "private, max-age=604800, immutable" : "private, no-store";
  // SVG 内联打开时禁脚本（文件内容不可信，不能借云盘域名执行）
  const fileSec = f.mime === "image/svg+xml"
    ? { ...SEC_HEADERS, "content-security-policy": "sandbox" } : SEC_HEADERS;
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
        ...fileSec,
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
      ...fileSec,
      "content-type": f.mime,
      "content-length": String(total),
      "accept-ranges": "bytes",
      "content-disposition": disposition,
      "cache-control": cache,
    },
  });
}

// 删除先进回收站（软删除，只打标记，桶文件不动），彻底删除才真删
async function handleDelete(id: string, req: Request): Promise<Response> {
  if (!ID_RE.test(id)) return Response.json({ error: "文件不存在" }, { status: 404 });
  if (await fileLockedFor(req, id)) return Response.json({ error: "这个文件在上锁文件夹里，先解锁再操作" }, { status: 403 });
  await sql`UPDATE file_meta SET deleted_at = now() WHERE id = ${id}`;
  return Response.json({ ok: true });
}
async function handleRestore(id: string, req: Request): Promise<Response> {
  if (!ID_RE.test(id)) return Response.json({ error: "文件不存在" }, { status: 404 });
  if (await fileLockedFor(req, id)) return Response.json({ error: "这个文件在上锁文件夹里，先解锁再操作" }, { status: 403 });
  await sql`UPDATE file_meta SET deleted_at = NULL WHERE id = ${id}`;
  return Response.json({ ok: true });
}
async function handlePurge(id: string, req: Request): Promise<Response> {
  if (!ID_RE.test(id)) return Response.json({ error: "文件不存在" }, { status: 404 });
  if (await fileLockedFor(req, id)) return Response.json({ error: "这个文件在上锁文件夹里，先解锁再操作" }, { status: 403 });
  const rows = (await sql`SELECT parts, storage FROM file_meta WHERE id = ${id}`) as { parts: string | null; storage: string }[];
  // 先删仓库本体，成功才删记录，避免记录没了文件还占 Blomp 空间找不到
  const parts = rows.length ? parseParts(rows[0]!.parts) : null;
  try {
    if (parts) {
      for (const p of parts) { try { await s3.delete(p.key); } catch {} }
    } else if (rows[0]?.storage === "blomp") {
      await blompDelete(id);
    } else {
      await s3.delete(id);
    }
  } catch (e) {
    return Response.json({ error: "仓库文件没删掉，记录保留：" + (e instanceof Error ? e.message : "稍后再试") }, { status: 502 });
  }
  await sql`DELETE FROM file_meta WHERE id = ${id}`;
  return Response.json({ ok: true });
}
async function handleFav(id: string, req: Request): Promise<Response> {
  if (!ID_RE.test(id)) return Response.json({ error: "文件不存在" }, { status: 404 });
  if (await fileLockedFor(req, id)) return Response.json({ error: "这个文件在上锁文件夹里，先解锁再操作" }, { status: 403 });
  const rows = (await sql`UPDATE file_meta SET fav = NOT fav WHERE id = ${id} RETURNING fav`) as { fav: boolean }[];
  if (!rows.length) return Response.json({ error: "文件不存在" }, { status: 404 });
  return Response.json({ ok: true, fav: !!rows[0]!.fav });
}

// ---------- 文件夹（新建/重命名/删除/密码锁/解锁/移动） ----------
async function handleFolderCreate(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { name?: string };
  const name = (body.name ?? "").trim().slice(0, 60);
  if (!name) return Response.json({ error: "文件夹名称不能为空" }, { status: 400 });
  const id = newId();
  await sql`INSERT INTO folders (id, name) VALUES (${id}, ${name})`;
  return Response.json({ id, name });
}
async function handleFolderRename(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { id?: string; name?: string };
  const folder = await getFolder((body.id ?? "").trim());
  const name = (body.name ?? "").trim().slice(0, 60);
  if (!folder) return Response.json({ error: "文件夹不存在" }, { status: 404 });
  if (!name) return Response.json({ error: "文件夹名称不能为空" }, { status: 400 });
  await sql`UPDATE folders SET name = ${name} WHERE id = ${folder.id}`;
  return Response.json({ ok: true });
}
async function handleFolderDelete(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { id?: string };
  const folder = await getFolder((body.id ?? "").trim());
  if (!folder) return Response.json({ error: "文件夹不存在" }, { status: 404 });
  // 上锁未解锁不能删（删了文件移回根目录等于变相解锁）
  if (folder.pw_hash && !unlockedIds(req, [folder]).has(folder.id))
    return Response.json({ error: "这个文件夹已上锁，先解锁再删除" }, { status: 403 });
  await sql`UPDATE file_meta SET folder = NULL WHERE folder = ${folder.id}`;
  await sql`DELETE FROM folders WHERE id = ${folder.id}`;
  return Response.json({ ok: true });
}
async function handleFolderPassword(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { id?: string; old?: string; new?: string };
  const folder = await getFolder((body.id ?? "").trim());
  if (!folder) return Response.json({ error: "文件夹不存在" }, { status: 404 });
  const newPw = body.new ?? "";
  if (folder.pw_hash && folderPwHash(folder.id, body.old ?? "") !== folder.pw_hash)
    return Response.json({ error: "现在的密码不对" }, { status: 403 });
  if (newPw && newPw.length < 4) return Response.json({ error: "密码至少 4 位" }, { status: 400 });
  const pwHash = newPw ? folderPwHash(folder.id, newPw) : null;
  await sql`UPDATE folders SET pw_hash = ${pwHash} WHERE id = ${folder.id}`;
  // 设置/改密码后本会话保持解锁；取消密码则清掉该文件夹标记
  const folders = await listFolders();
  const updated = folders.find((f) => f.id === folder.id) ?? null;
  const entries = nextUnlockEntries(req, folders, folder.id, pwHash ? updated : null);
  return Response.json(
    { ok: true, locked: !!pwHash },
    { headers: { "set-cookie": unlockCookie(req, entries) } },
  );
}
async function handleFolderUnlock(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { id?: string; password?: string };
  const folder = await getFolder((body.id ?? "").trim());
  if (!folder) return Response.json({ error: "文件夹不存在" }, { status: 404 });
  if (!folder.pw_hash) return Response.json({ ok: true, files: [] });
  const ip = clientIp(req) + ":folder:" + folder.id;
  const rec = loginFails.get(ip);
  if (rec && rec.until > Date.now()) return Response.json({ error: "密码错太多次了，请 10 分钟后再试" }, { status: 429 });
  if (folderPwHash(folder.id, body.password ?? "") !== folder.pw_hash) {
    const count = (rec?.count ?? 0) + 1;
    loginFails.set(ip, { count, until: count >= 10 ? Date.now() + 10 * 60 * 1000 : 0 });
    return Response.json({ error: "密码不对，再试一次" }, { status: 403 });
  }
  loginFails.delete(ip);
  const folders = await listFolders();
  const entries = nextUnlockEntries(req, folders, folder.id, folder);
  // 把该文件夹文件一并返回，页面合并进列表不用刷新（上传选位置时不丢已选文件）
  const rows = (await sql`
    SELECT id, name, mime, size, created_at, fav, deleted_at, folder, parts, tags, storage, enc_meta FROM file_meta
    WHERE folder = ${folder.id} ORDER BY created_at DESC
  `) as FileRow[];
  const files = rows.map((f) => fileOut(f));
  return Response.json({ ok: true, files }, { headers: { "set-cookie": unlockCookie(req, entries) } });
}
async function handleRename(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { fileId?: string; name?: string };
  const fileId = (body.fileId ?? "").trim();
  const name = (body.name ?? "").trim().slice(0, 200);
  if (!ID_RE.test(fileId)) return Response.json({ error: "文件不存在" }, { status: 404 });
  if (!name) return Response.json({ error: "文件名不能为空" }, { status: 400 });
  if (await fileLockedFor(req, fileId))
    return Response.json({ error: "这个文件在上锁文件夹里，先解锁再操作" }, { status: 403 });
  const rows = (await sql`UPDATE file_meta SET name = ${name} WHERE id = ${fileId} RETURNING id`) as { id: string }[];
  if (!rows.length) return Response.json({ error: "文件不存在" }, { status: 404 });
  return Response.json({ ok: true, name });
}
async function handleMove(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { fileId?: string; folder?: string };
  const fileId = (body.fileId ?? "").trim();
  if (!ID_RE.test(fileId)) return Response.json({ error: "文件不存在" }, { status: 404 });
  if (await fileLockedFor(req, fileId))
    return Response.json({ error: "这个文件在上锁文件夹里，先解锁再操作" }, { status: 403 });
  const target = await resolveTargetFolder(req, body.folder);
  if ("error" in target) return Response.json({ error: target.error }, { status: target.status });
  const rows = (await sql`UPDATE file_meta SET folder = ${target.folder} WHERE id = ${fileId} RETURNING id`) as { id: string }[];
  if (!rows.length) return Response.json({ error: "文件不存在" }, { status: 404 });
  return Response.json({ ok: true });
}


// ---------- 复制（文件 / 文件夹）：真复制桶对象，失败回滚不假成功 ----------
async function copyObject(srcKey: string, dstKey: string, size: number, storage = "local"): Promise<void> {
  const cfg = storage === "blomp" ? await loadBlompCfg() : null;
  if (storage === "blomp" && !cfg) throw new Error("Blomp 仓库未配置");
  const getUrl = cfg ? blompPresign(cfg, "GET", srcKey) : s3.presign(srcKey, { method: "GET", expiresIn: 3600 });
  const putUrl = cfg ? blompPresign(cfg, "PUT", dstKey) : s3.presign(dstKey, { method: "PUT", expiresIn: 3600 });
  const got = await fetch(getUrl);
  if (!got.ok || !got.body) throw new Error("读取原文件失败（" + got.status + "）");
  const put = await fetch(putUrl, {
    method: "PUT",
    body: got.body,
    headers: size > 0 ? { "content-length": String(size) } : undefined,
    // @ts-ignore 流式请求体需要 duplex
    duplex: "half",
  });
  if (!put.ok) throw new Error("写入副本失败（" + put.status + "）");
  const ok = cfg ? (await blompHead(cfg, dstKey)).ok : await s3.file(dstKey).exists();
  if (!ok) throw new Error("副本保存失败，请重试");
}
function copyName(name: string): string {
  const dot = name.lastIndexOf(".");
  if (dot > 0) return name.slice(0, dot) + " 副本" + name.slice(dot);
  return name + " 副本";
}
function fileOut(f: FileRow) {
  return {
    id: f.id, name: f.name, mime: f.mime, size: Number(f.size),
    created: new Date(f.created_at).getTime(), fav: !!f.fav,
    deleted: f.deleted_at ? new Date(f.deleted_at).getTime() : 0, folder: f.folder || "",
    chunked: !!parseParts(f.parts), tags: parseTags(f.tags),
    storage: f.storage === "blomp" ? "blomp" : "local",
    enc: !!f.enc_meta, encMeta: f.enc_meta ? JSON.parse(f.enc_meta) : null,
  };
}
// 复制一行文件到目标文件夹；分片文件逐片复制成新分片。返回新行与新对象 key（回滚用）
async function copyFileRow(src: FileRow, destFolder: string | null, name: string): Promise<{ row: FileRow; keys: string[] }> {
  const newFileId = newId();
  const keys: string[] = [];
  try {
    const parts = parseParts(src.parts);
    let partsJson: string | null = null;
    if (parts) {
      const newParts: PartInfo[] = [];
      for (const part of parts) {
        const nk = "chunk" + newId();
        await copyObject(part.key, nk, part.size);
        keys.push(nk);
        newParts.push({ key: nk, size: part.size });
      }
      partsJson = JSON.stringify(newParts);
    } else {
      await copyObject(src.id, newFileId, src.enc_meta ? Number(src.size) + 16 : Number(src.size), src.storage);
      keys.push(newFileId);
    }
    const rows = (await sql`
      INSERT INTO file_meta (id, name, mime, size, folder, parts, storage, enc_meta)
      VALUES (${newFileId}, ${name.slice(0, 255)}, ${src.mime}, ${Number(src.size)}, ${destFolder}, ${partsJson}, ${src.storage ?? "local"}, ${src.enc_meta ?? null})
      RETURNING id, name, mime, size, created_at, fav, deleted_at, folder, parts, tags, storage, enc_meta
    `) as FileRow[];
    return { row: rows[0]!, keys };
  } catch (e) {
    for (const k of keys) { try { if (src.storage === "blomp") await blompDelete(k); else await s3.delete(k); } catch {} }
    throw e;
  }
}
async function handleCopy(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { fileId?: string; folder?: string };
  const fileId = (body.fileId ?? "").trim();
  if (!ID_RE.test(fileId)) return Response.json({ error: "文件不存在" }, { status: 404 });
  if (await fileLockedFor(req, fileId))
    return Response.json({ error: "这个文件在上锁文件夹里，先解锁再操作" }, { status: 403 });
  const target = await resolveTargetFolder(req, body.folder);
  if ("error" in target) return Response.json({ error: target.error }, { status: target.status });
  const rows = (await sql`
    SELECT id, name, mime, size, created_at, fav, deleted_at, folder, parts, tags, storage, enc_meta FROM file_meta WHERE id = ${fileId}
  `) as FileRow[];
  if (!rows.length || rows[0]!.deleted_at) return Response.json({ error: "文件不存在" }, { status: 404 });
  const src = rows[0]!;
  const name = (src.folder || null) === target.folder ? copyName(src.name) : src.name;
  try {
    const { row } = await copyFileRow(src, target.folder, name);
    return Response.json({ ok: true, file: fileOut(row) });
  } catch (e) {
    return Response.json({ error: "复制失败：" + (e instanceof Error ? e.message : "稍后再试") }, { status: 500 });
  }
}
async function handleFolderCopy(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { id?: string; name?: string };
  const folder = await getFolder((body.id ?? "").trim());
  if (!folder) return Response.json({ error: "文件夹不存在" }, { status: 404 });
  if (folder.pw_hash && !unlockedIds(req, [folder]).has(folder.id))
    return Response.json({ error: "这个文件夹已上锁，先解锁再复制" }, { status: 403 });
  const name = ((body.name ?? "").trim() || folder.name + " 副本").slice(0, 60);
  const srcFiles = (await sql`
    SELECT id, name, mime, size, created_at, fav, deleted_at, folder, parts, tags, storage, enc_meta FROM file_meta
    WHERE folder = ${folder.id} AND deleted_at IS NULL ORDER BY created_at ASC
  `) as FileRow[];
  const newFolderId = newId();
  await sql`INSERT INTO folders (id, name) VALUES (${newFolderId}, ${name})`;
  const done: { row: FileRow; keys: string[] }[] = [];
  try {
    for (const src of srcFiles) done.push(await copyFileRow(src, newFolderId, src.name));
  } catch (e) {
    // 全部回滚：删已复制文件记录与对象，再删新文件夹
    for (const d of done) {
      await sql`DELETE FROM file_meta WHERE id = ${d.row.id}`;
      for (const k of d.keys) { try { if (d.row.storage === "blomp") await blompDelete(k); else await s3.delete(k); } catch {} }
    }
    await sql`DELETE FROM folders WHERE id = ${newFolderId}`;
    return Response.json({ error: "复制文件夹失败，已回滚：" + (e instanceof Error ? e.message : "稍后再试") }, { status: 500 });
  }
  return Response.json({
    ok: true,
    folder: { id: newFolderId, name },
    files: done.map((d) => fileOut(d.row)),
  });
}

// ---------- 文本文档 / 压缩 / 解压 ----------
const TEXT_MAX = 2 * 1024 * 1024; // 文本编辑上限 2MB
const ZIP_MAX_TOTAL = 200 * 1024 * 1024; // 压缩/解压总大小上限 200MB（内存打包）
const ZIP_MAX_COUNT = 500;
async function putObject(key: string, data: Uint8Array, mime: string, storage = "local"): Promise<void> {
  const cfg = storage === "blomp" ? await loadBlompCfg() : null;
  if (storage === "blomp" && !cfg) throw new Error("Blomp 仓库未配置");
  const putUrl = cfg ? blompPresign(cfg, "PUT", key) : s3.presign(key, { method: "PUT", expiresIn: 3600 });
  const put = await fetch(putUrl, {
    method: "PUT", body: data,
    headers: { "content-length": String(data.length), "content-type": mime },
  });
  if (!put.ok) throw new Error("写入失败（" + put.status + "）");
  const ok = cfg ? (await blompHead(cfg, key)).ok : await s3.file(key).exists();
  if (!ok) throw new Error("保存失败，请重试");
}
async function readFileBytes(row: FileRow): Promise<Uint8Array> {
  if (row.enc_meta) throw new Error("加密文件不能在线编辑/打包，请下载解密后再处理");
  const parts = parseParts(row.parts);
  if (!parts && row.storage === "blomp") {
    const cfg = await loadBlompCfg();
    if (!cfg) throw new Error("Blomp 仓库未配置");
    const r = await blompFetch(cfg, "GET", row.id);
    if (!r.ok) throw new Error("从 Blomp 读取失败（" + r.status + "）");
    return new Uint8Array(await r.arrayBuffer());
  }
  if (!parts) return new Uint8Array(await s3.file(row.id).arrayBuffer());
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (const p of parts) {
    const b = new Uint8Array(await s3.file(p.key).arrayBuffer());
    chunks.push(b); total += b.length;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}
async function getFileRow(id: string): Promise<FileRow | null> {
  if (!ID_RE.test(id)) return null;
  const rows = (await sql`
    SELECT id, name, mime, size, created_at, fav, deleted_at, folder, parts, tags, storage, enc_meta FROM file_meta WHERE id = ${id}
  `) as FileRow[];
  return rows[0] && !rows[0].deleted_at ? rows[0] : null;
}
function isTextName(name: string, mime: string): boolean {
  return /\.(txt|md|log|csv|json)$/i.test(name) || mime.startsWith("text/");
}

// ---------- 无后缀文件嗅探（见 sniff.ts）----------
// 只读头部 64KB 判定，不把大文件读进内存；判定出具体类型就回写 mime，
// 文件名不动。之后图标/分类/打开方式都按新 mime 走，不必每次重嗅。
const SNIFF_HEAD = 65536;
async function readFileHead(row: { id: string; parts: string | null; storage?: string }, n = SNIFF_HEAD): Promise<Uint8Array> {
  const parts = parseParts(row.parts);
  const key = parts ? parts[0]!.key : row.id;
  if (!parts && row.storage === "blomp") {
    const cfg = await loadBlompCfg();
    if (!cfg) throw new Error("Blomp 仓库未配置");
    const r = await blompFetch(cfg, "GET", key, { range: `bytes=0-${n - 1}` });
    if (!r.ok && r.status !== 206) throw new Error("从 Blomp 读取失败（" + r.status + "）");
    return new Uint8Array(await r.arrayBuffer());
  }
  return new Uint8Array(await s3.file(key).slice(0, n).arrayBuffer());
}
async function sniffRow(row: FileRow): Promise<SniffResult> {
  if (!needsSniff(row.name, row.mime)) return kindFromNameMime(row.name, row.mime);
  const r = sniffBytes(await readFileHead(row));
  if (r.mime !== row.mime) {
    try { await sql`UPDATE file_meta SET mime = ${r.mime} WHERE id = ${row.id}`; } catch {}
    row.mime = r.mime;
  }
  return r;
}
// 上传登记后顺手嗅探一次（失败不影响上传结果，点击时还会再嗅）
async function sniffAfterUpload(id: string, name: string, mime: string, partsJson?: string | null, storage = "local"): Promise<void> {
  if (!needsSniff(name, mime)) return;
  try {
    const r = sniffBytes(await readFileHead({ id, parts: partsJson ?? null, storage }));
    if (r.mime !== mime) await sql`UPDATE file_meta SET mime = ${r.mime} WHERE id = ${id}`;
  } catch {}
}
// 点击未知文件时前端先调这个：识别类型并回写 mime，再按 kind 打开
async function handleSniff(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { fileId?: string };
  const row = await getFileRow((body.fileId ?? "").trim());
  if (!row) return Response.json({ error: "文件不存在" }, { status: 404 });
  if (await fileLockedFor(req, row.id))
    return Response.json({ error: "这个文件在上锁文件夹里，先解锁再操作" }, { status: 403 });
  try {
    const r = await sniffRow(row);
    return Response.json({ ok: true, kind: r.kind, mime: r.mime, label: r.label, encoding: r.encoding ?? null });
  } catch (e) {
    return Response.json({ error: "识别失败：" + (e instanceof Error ? e.message : "稍后再试") }, { status: 500 });
  }
}
async function handleTextCreate(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { name?: string; folder?: string };
  let name = (body.name ?? "").trim().slice(0, 200) || "新建文本文档.txt";
  if (!/\.[a-z0-9]{1,10}$/i.test(name)) name += ".txt";
  const target = await resolveTargetFolder(req, body.folder);
  if ("error" in target) return Response.json({ error: target.error }, { status: target.status });
  const id = newId();
  try {
    await putObject(id, new Uint8Array(0), "text/plain; charset=utf-8");
    const rows = (await sql`
      INSERT INTO file_meta (id, name, mime, size, folder, parts)
      VALUES (${id}, ${name}, ${"text/plain"}, ${0}, ${target.folder}, ${null})
      RETURNING id, name, mime, size, created_at, fav, deleted_at, folder, parts
    `) as FileRow[];
    return Response.json({ ok: true, file: fileOut(rows[0]!) });
  } catch (e) {
    try { await s3.delete(id); } catch {}
    return Response.json({ error: "新建失败：" + (e instanceof Error ? e.message : "稍后再试") }, { status: 500 });
  }
}
async function handleTextGet(req: Request, id: string): Promise<Response> {
  const row = await getFileRow(id);
  if (!row) return Response.json({ error: "文件不存在" }, { status: 404 });
  if (await fileLockedFor(req, id))
    return Response.json({ error: "这个文件在上锁文件夹里，先解锁再操作" }, { status: 403 });
  if (Number(row.size) > TEXT_MAX) return Response.json({ error: "文件超过 2MB，不能在线编辑，请下载查看" }, { status: 400 });
  const bytes = await readFileBytes(row);
  // 无后缀文件按内容判定：是文本（UTF-8/GBK/UTF-16）就打开编辑，并回写 mime
  const t = decodeText(bytes);
  if (!t) {
    const r = sniffBytes(bytes);
    return Response.json({ error: "这个文件识别为「" + r.label + "」，不是文本，不能用文本编辑打开" }, { status: 400 });
  }
  if (row.mime !== "text/plain") {
    try { await sql`UPDATE file_meta SET mime = ${"text/plain"} WHERE id = ${row.id}`; } catch {}
  }
  return Response.json({ ok: true, name: row.name, content: t.text, encoding: t.encoding });
}
async function handleTextSave(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { fileId?: string; content?: string };
  const row = await getFileRow((body.fileId ?? "").trim());
  if (!row) return Response.json({ error: "文件不存在" }, { status: 404 });
  if (await fileLockedFor(req, row.id))
    return Response.json({ error: "这个文件在上锁文件夹里，先解锁再操作" }, { status: 403 });
  if (parseParts(row.parts)) return Response.json({ error: "分片大文件不能在线编辑" }, { status: 400 });
  if (!isTextName(row.name, row.mime)) {
    // 无后缀文件：原内容确是文本才允许保存，防把二进制文件冲掉
    if (Number(row.size) > TEXT_MAX) return Response.json({ error: "不是文本文档" }, { status: 400 });
    const old = await readFileBytes(row);
    if (!decodeText(old)) {
      const r = sniffBytes(old);
      return Response.json({ error: "这个文件识别为「" + r.label + "」，不是文本，未保存" }, { status: 400 });
    }
  }
  const bytes = new TextEncoder().encode(String(body.content ?? ""));
  if (bytes.length > TEXT_MAX) return Response.json({ error: "内容超过 2MB 上限，未保存" }, { status: 400 });
  try {
    await putObject(row.id, bytes, "text/plain; charset=utf-8", row.storage);
    await sql`UPDATE file_meta SET size = ${bytes.length}, mime = ${"text/plain"} WHERE id = ${row.id}`;
    return Response.json({ ok: true, size: bytes.length });
  } catch (e) {
    return Response.json({ error: "保存失败：" + (e instanceof Error ? e.message : "稍后再试") }, { status: 500 });
  }
}

// ---------- Office 在线编辑（docx/pptx/xlsx，见 office.ts 的方案说明） ----------
// 全部接口都在登录后（路由层统一拦截），无分享链接；文件不经过第三方服务。
function officeHash(bytes: Uint8Array): string {
  return new Bun.CryptoHasher("sha256").update(bytes).digest("hex");
}
async function officeRowOrError(
  req: Request, id: string,
): Promise<{ row: FileRow; kind: NonNullable<ReturnType<typeof officeKind>> } | { res: Response }> {
  const row = await getFileRow(id.trim());
  if (!row) return { res: Response.json({ error: "文件不存在" }, { status: 404 }) };
  if (await fileLockedFor(req, row.id))
    return { res: Response.json({ error: "这个文件在上锁文件夹里，先解锁再操作" }, { status: 403 }) };
  if (isLegacyOffice(row.name))
    return { res: Response.json({ error: "doc/ppt/xls 是老格式，不能直接在线改。用 WPS/Office 打开后另存为 docx/pptx/xlsx 再上传，就能在这里改了" }, { status: 400 }) };
  // 无后缀 Office 文件按内容嗅探（ZIP 容器里的 word/ppt/xl 部件）
  let kind = officeKind(row.name) || officeKindFromMime(row.mime);
  if (!kind && needsSniff(row.name, row.mime)) {
    const r = await sniffRow(row);
    if (r.kind === "legacy-office")
      return { res: Response.json({ error: "这个文件识别为老格式 Office（doc/xls/ppt），不能直接在线改。用 WPS/Office 打开后另存为 docx/pptx/xlsx 再上传，就能在这里改了" }, { status: 400 }) };
    kind = officeKindFromMime(r.mime);
  }
  if (!kind) return { res: Response.json({ error: "不是可在线编辑的 Office 文件（只支持 docx/pptx/xlsx）" }, { status: 400 }) };
  if (parseParts(row.parts))
    return { res: Response.json({ error: "分片大文件不能在线编辑" }, { status: 400 }) };
  if (Number(row.size) > OFFICE_MAX_BYTES)
    return { res: Response.json({ error: "文件超过 50MB，不能在线编辑，请下载后修改" }, { status: 400 }) };
  return { row, kind };
}
async function handleOfficeGet(req: Request, id: string): Promise<Response> {
  const got = await officeRowOrError(req, id);
  if ("res" in got) return got.res;
  try {
    const bytes = await readFileBytes(got.row);
    const groups = extractOffice(got.kind, bytes);
    return Response.json({ ok: true, name: got.row.name, kind: got.kind, hash: officeHash(bytes), groups });
  } catch (e) {
    return Response.json({ error: e instanceof Error ? e.message : "打开失败" }, { status: 400 });
  }
}
async function handleOfficeSave(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as {
    fileId?: string; baseHash?: string; edits?: OfficeEdit[];
  };
  const got = await officeRowOrError(req, body.fileId ?? "");
  if ("res" in got) return got.res;
  const edits = Array.isArray(body.edits) ? body.edits : [];
  if (!edits.length) return Response.json({ error: "没有要保存的修改" }, { status: 400 });
  try {
    const bytes = await readFileBytes(got.row);
    // 打开后文件被别处改过就拒绝覆盖，避免把新内容冲掉
    if (!body.baseHash || officeHash(bytes) !== body.baseHash)
      return Response.json({ error: "文件在打开后被改过，为避免覆盖新内容，这次没保存。关掉重新打开再改" }, { status: 409 });
    const rebuilt = applyOfficeEdits(got.kind, bytes, edits.map((e) => ({
      part: String(e?.part ?? ""), index: Number(e?.index), text: String(e?.text ?? ""),
    })));
    if (rebuilt.length > OFFICE_MAX_BYTES)
      return Response.json({ error: "保存后文件超过 50MB 上限，未保存" }, { status: 400 });
    await putObject(got.row.id, rebuilt, got.row.mime, got.row.storage);
    await sql`UPDATE file_meta SET size = ${rebuilt.length} WHERE id = ${got.row.id}`;
    return Response.json({ ok: true, size: rebuilt.length, hash: officeHash(rebuilt) });
  } catch (e) {
    return Response.json({ error: "保存失败：" + (e instanceof Error ? e.message : "稍后再试") }, { status: 400 });
  }
}

// ZIP 手写实现（store + deflate），不加依赖
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++) c = CRC_TABLE[(c ^ data[i]!) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function dosTime(d: Date): { time: number; date: number } {
  const time = (d.getHours() << 11) | (d.getMinutes() << 5) | Math.floor(d.getSeconds() / 2);
  const date = ((Math.max(1980, d.getFullYear()) - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  return { time, date };
}
type ZipEntry = { name: string; data: Uint8Array };
function buildZip(entries: ZipEntry[]): Uint8Array {
  const enc = new TextEncoder();
  const chunks: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;
  const { time, date } = dosTime(new Date());
  for (const e of entries) {
    const nameBytes = enc.encode(e.name);
    const crc = crc32(e.data);
    // 已压缩的媒体/压缩包用 store，其余 deflate；deflate 更大也回退 store
    let method = 0;
    let payload: Uint8Array = e.data;
    if (!/\.(zip|rar|7z|gz|jpg|jpeg|png|gif|webp|mp4|mov|mkv|mp3|m4a|heic|heif|avif|pdf)$/i.test(e.name) && e.data.length > 64) {
      const def = new Uint8Array(deflateRawSync(e.data, { level: 6 }));
      if (def.length < e.data.length) { method = 8; payload = def; }
    }
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true);
    local.setUint16(4, 20, true);
    local.setUint16(6, 0x0800, true); // UTF-8 文件名
    local.setUint16(8, method, true);
    local.setUint16(10, time, true);
    local.setUint16(12, date, true);
    local.setUint32(14, crc, true);
    local.setUint32(18, payload.length, true);
    local.setUint32(22, e.data.length, true);
    local.setUint16(26, nameBytes.length, true);
    chunks.push(new Uint8Array(local.buffer), nameBytes, payload);
    const cen = new DataView(new ArrayBuffer(46));
    cen.setUint32(0, 0x02014b50, true);
    cen.setUint16(4, 20, true);
    cen.setUint16(6, 20, true);
    cen.setUint16(8, 0x0800, true);
    cen.setUint16(10, method, true);
    cen.setUint16(12, time, true);
    cen.setUint16(14, date, true);
    cen.setUint32(16, crc, true);
    cen.setUint32(20, payload.length, true);
    cen.setUint32(24, e.data.length, true);
    cen.setUint16(28, nameBytes.length, true);
    cen.setUint32(42, offset, true);
    central.push(new Uint8Array(cen.buffer), nameBytes);
    offset += 30 + nameBytes.length + payload.length;
  }
  let cenSize = 0;
  for (const c of central) cenSize += c.length;
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true);
  end.setUint16(8, entries.length, true);
  end.setUint16(10, entries.length, true);
  end.setUint32(12, cenSize, true);
  end.setUint32(16, offset, true);
  const all = [...chunks, ...central, new Uint8Array(end.buffer)];
  let total = 0;
  for (const c of all) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of all) { out.set(c, off); off += c.length; }
  return out;
}
type ZipMeta = {
  rawName: string; base: string; method: number; crc: number;
  compSize: number; rawSize: number; localOff: number;
};
// 只读中央目录：校验与 parseZip 完全一致（加密/ZIP64/数量/总大小），不解压数据
function listZipMeta(data: Uint8Array): ZipMeta[] {
  if (data.length < 22) throw new Error("不是有效的 ZIP 文件");
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let eocd = -1;
  for (let i = data.length - 22; i >= Math.max(0, data.length - 22 - 65536); i--) {
    if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("不是有效的 ZIP 文件（找不到目录）");
  const count = dv.getUint16(eocd + 10, true);
  const cenOff = dv.getUint32(eocd + 16, true);
  if (count === 0xffff || cenOff === 0xffffffff) throw new Error("ZIP64 大文件暂不支持解压");
  if (count > ZIP_MAX_COUNT) throw new Error("压缩包里文件太多（超过 " + ZIP_MAX_COUNT + " 个），未解压");
  const dec = new TextDecoder();
  const out: ZipMeta[] = [];
  let p = cenOff;
  let totalOut = 0;
  for (let i = 0; i < count; i++) {
    if (p + 46 > data.length || dv.getUint32(p, true) !== 0x02014b50) throw new Error("ZIP 目录损坏");
    const flags = dv.getUint16(p + 8, true);
    const method = dv.getUint16(p + 10, true);
    const crc = dv.getUint32(p + 16, true);
    const compSize = dv.getUint32(p + 20, true);
    const rawSize = dv.getUint32(p + 24, true);
    const nameLen = dv.getUint16(p + 28, true);
    const extraLen = dv.getUint16(p + 30, true);
    const commentLen = dv.getUint16(p + 32, true);
    const localOff = dv.getUint32(p + 42, true);
    const rawName = dec.decode(data.subarray(p + 46, p + 46 + nameLen));
    p += 46 + nameLen + extraLen + commentLen;
    if (flags & 1) throw new Error("加密的 ZIP 暂不支持解压");
    if (compSize === 0xffffffff || rawSize === 0xffffffff) throw new Error("ZIP64 大文件暂不支持解压");
    // 防 zip slip：只取文件名部分，子目录拍平，.. / 绝对路径全部丢弃
    const base = rawName.replace(/\\/g, "/").split("/").filter((x) => x && x !== "." && x !== "..").pop() || "";
    if (!base || rawName.endsWith("/") || rawName.startsWith("__MACOSX/")) continue;
    totalOut += rawSize;
    if (totalOut > ZIP_MAX_TOTAL) throw new Error("解压后总大小超过 200MB 上限，未解压");
    out.push({ rawName, base: base.slice(0, 255), method, crc, compSize, rawSize, localOff });
  }
  if (!out.length) throw new Error("压缩包里没有可解压的文件");
  return out;
}
function parseZip(data: Uint8Array): ZipEntry[] {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const out: ZipEntry[] = [];
  for (const m of listZipMeta(data)) {
    if (m.localOff + 30 > data.length || dv.getUint32(m.localOff, true) !== 0x04034b50) throw new Error("ZIP 内容损坏");
    const lNameLen = dv.getUint16(m.localOff + 26, true);
    const lExtraLen = dv.getUint16(m.localOff + 28, true);
    const start = m.localOff + 30 + lNameLen + lExtraLen;
    const comp = data.subarray(start, start + m.compSize);
    if (comp.length !== m.compSize) throw new Error("ZIP 内容损坏（截断）");
    let raw: Uint8Array;
    if (m.method === 0) raw = new Uint8Array(comp);
    else if (m.method === 8) {
      try { raw = new Uint8Array(inflateRawSync(comp, { maxOutputLength: ZIP_MAX_TOTAL })); }
      catch { throw new Error("ZIP 解压失败（数据损坏或过大）"); }
    } else throw new Error("ZIP 压缩方式不支持（method " + m.method + "）");
    if (raw.length !== m.rawSize) throw new Error("ZIP 内容损坏（大小不符）");
    if (crc32(raw) !== m.crc) throw new Error("ZIP 校验失败（文件损坏）");
    out.push({ name: m.base, data: raw });
  }
  return out;
}
// ZIP 名称校验（与客户端同一规则）：传了 name 就必须合法，空名/只有 .zip/非法字符一律 400，
// 不再静默换成默认名；没传 name（旧调用）才用默认名。
function validateZipName(raw: unknown): { name: string } | { error: string } {
  if (typeof raw !== "string") return { error: "压缩包名称不能为空" };
  const n = raw.trim();
  if (!n) return { error: "压缩包名称不能为空" };
  if (n.length > 200) return { error: "名称太长（最多 200 字）" };
  if (/[\\\/:*?"<>|]/.test(n) || /[\u0000-\u001f]/.test(n))
    return { error: '名称不能包含 \\ / : * ? " < > | 这些字符' };
  const stem = n.replace(/\.zip$/i, "").trim();
  if (!stem) return { error: "压缩包名称不能为空（不能只有 .zip）" };
  if (/^\.+$/.test(stem)) return { error: "压缩包名称不能只有点" };
  return { name: stem + ".zip" };
}
function throwIfAborted(req: Request): void {
  if (req.signal && req.signal.aborted) throw new Error("已取消");
}
function dedupeName(name: string, used: Set<string>): string {
  if (!used.has(name)) { used.add(name); return name; }
  const dot = name.lastIndexOf(".");
  const stem = dot > 0 ? name.slice(0, dot) : name;
  const ext = dot > 0 ? name.slice(dot) : "";
  for (let i = 2; ; i++) {
    const cand = stem + " (" + i + ")" + ext;
    if (!used.has(cand)) { used.add(cand); return cand; }
  }
}
async function handleZipCreate(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as {
    fileIds?: string[]; folderId?: string; name?: string; destFolder?: string;
  };
  let rows: FileRow[] = [];
  let zipName = "";
  if (body.name !== undefined) {
    const v = validateZipName(body.name);
    if ("error" in v) return Response.json({ error: v.error }, { status: 400 });
    zipName = v.name;
  }
  let dest: string | null = null;
  if (body.folderId) {
    const folder = await getFolder(body.folderId.trim());
    if (!folder) return Response.json({ error: "文件夹不存在" }, { status: 404 });
    if (folder.pw_hash && !unlockedIds(req, [folder]).has(folder.id))
      return Response.json({ error: "这个文件夹已上锁，先解锁再压缩" }, { status: 403 });
    rows = (await sql`
      SELECT id, name, mime, size, created_at, fav, deleted_at, folder, parts, tags, storage, enc_meta FROM file_meta
      WHERE folder = ${folder.id} AND deleted_at IS NULL ORDER BY created_at ASC
    `) as FileRow[];
    if (!zipName) zipName = folder.name + ".zip";
    dest = null; // 文件夹压缩包放「未分类」
  } else {
    const ids = Array.isArray(body.fileIds) ? body.fileIds.slice(0, ZIP_MAX_COUNT + 1) : [];
    if (!ids.length) return Response.json({ error: "先选要压缩的文件" }, { status: 400 });
    for (const id of ids) {
      const row = await getFileRow(String(id).trim());
      if (!row) return Response.json({ error: "有文件不存在，未压缩" }, { status: 404 });
      if (await fileLockedFor(req, row.id))
        return Response.json({ error: "有文件在上锁文件夹里，先解锁再压缩" }, { status: 403 });
      rows.push(row);
    }
    const target = await resolveTargetFolder(req, body.destFolder ?? rows[0]!.folder ?? "");
    if ("error" in target) return Response.json({ error: target.error }, { status: target.status });
    dest = target.folder;
    if (!zipName) {
      zipName = rows.length === 1
        ? rows[0]!.name.replace(/\.[^.]+$/, "") + ".zip"
        : "压缩包.zip";
    }
  }
  if (!rows.length) return Response.json({ error: "没有可压缩的文件" }, { status: 400 });
  if (rows.length > ZIP_MAX_COUNT)
    return Response.json({ error: "文件太多（超过 " + ZIP_MAX_COUNT + " 个），未压缩" }, { status: 400 });
  const totalSize = rows.reduce((s, r) => s + Number(r.size), 0);
  if (totalSize > ZIP_MAX_TOTAL)
    return Response.json({ error: "总大小 " + fmtSize(totalSize) + " 超过 200MB 上限，未压缩" }, { status: 400 });
  if (!/\.zip$/i.test(zipName)) zipName += ".zip";
  const used = new Set<string>();
  const entries: ZipEntry[] = [];
  try {
    for (const r of rows) {
      throwIfAborted(req);
      entries.push({ name: dedupeName(r.name, used), data: await readFileBytes(r) });
    }
    throwIfAborted(req);
    const zip = buildZip(entries);
    throwIfAborted(req);
    const id = newId();
    try {
      await putObject(id, zip, "application/zip");
      throwIfAborted(req);
      const ins = (await sql`
        INSERT INTO file_meta (id, name, mime, size, folder, parts)
        VALUES (${id}, ${zipName}, ${"application/zip"}, ${zip.length}, ${dest}, ${null})
        RETURNING id, name, mime, size, created_at, fav, deleted_at, folder, parts
      `) as FileRow[];
      return Response.json({ ok: true, file: fileOut(ins[0]!) });
    } catch (e) {
      try { await s3.delete(id); } catch {}
      throw e;
    }
  } catch (e) {
    return Response.json({ error: "压缩失败：" + (e instanceof Error ? e.message : "稍后再试") }, { status: 500 });
  }
}
async function zipRowOrError(req: Request, fileId: string): Promise<{ row: FileRow } | { res: Response }> {
  const row = await getFileRow(fileId.trim());
  if (!row) return { res: Response.json({ error: "文件不存在" }, { status: 404 }) };
  if (await fileLockedFor(req, row.id))
    return { res: Response.json({ error: "这个文件在上锁文件夹里，先解锁再操作" }, { status: 403 }) };
  if (!/\.zip$/i.test(row.name) && row.mime !== "application/zip") {
    // 无后缀压缩包按内容嗅探；嗅出 Office 的引导去编辑，别把部件解出来
    const r = needsSniff(row.name, row.mime) ? await sniffRow(row) : kindFromNameMime(row.name, row.mime);
    if (r.kind === "office")
      return { res: Response.json({ error: "这个文件识别为「" + r.label + "」，点文件就能在线编辑，不用解压" }, { status: 400 }) };
    if (r.kind !== "zip")
      return { res: Response.json({ error: "这个文件识别为「" + r.label + "」，只支持解压 ZIP，其他格式暂不支持" }, { status: 400 }) };
  }
  if (Number(row.size) > ZIP_MAX_TOTAL)
    return { res: Response.json({ error: "压缩包超过 200MB 上限，未解压" }, { status: 400 }) };
  return { row };
}
// 解压预览：只读目录不落盘，告诉前端包里有什么、多大、拍平/重名多少
async function handleZipPreview(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { fileId?: string };
  const got = await zipRowOrError(req, body.fileId ?? "");
  if ("res" in got) return got.res;
  const row = got.row;
  let meta: ZipMeta[];
  try {
    meta = listZipMeta(await readFileBytes(row));
  } catch (e) {
    return Response.json({ error: e instanceof Error ? e.message : "读取压缩包失败" }, { status: 400 });
  }
  const seen = new Set<string>();
  let duplicates = 0, flattened = 0, totalSize = 0;
  for (const m of meta) {
    if (seen.has(m.base)) duplicates++; else seen.add(m.base);
    if (m.rawName.replace(/\\/g, "/").includes("/")) flattened++;
    totalSize += m.rawSize;
  }
  const baseName = (row.name.replace(/\.zip$/i, "") || "解压文件").slice(0, 60);
  const existing = await listFolders();
  const folderName = dedupeName(baseName, new Set(existing.map((f) => f.name)));
  return Response.json({
    ok: true, count: meta.length, totalSize, flattened, duplicates, folderName,
    entries: meta.map((m) => ({ name: m.base, path: m.rawName.slice(0, 255), size: m.rawSize })),
  });
}
async function handleZipExtract(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { fileId?: string };
  const got = await zipRowOrError(req, body.fileId ?? "");
  if ("res" in got) return got.res;
  const row = got.row;
  let entries: ZipEntry[];
  try {
    entries = parseZip(await readFileBytes(row));
  } catch (e) {
    return Response.json({ error: e instanceof Error ? e.message : "解压失败" }, { status: 400 });
  }
  const baseName = (row.name.replace(/\.zip$/i, "") || "解压文件").slice(0, 60);
  const existing = await listFolders();
  const usedFolder = new Set(existing.map((f) => f.name));
  const folderName = dedupeName(baseName, usedFolder);
  const folderId = newId();
  await sql`INSERT INTO folders (id, name) VALUES (${folderId}, ${folderName})`;
  const used = new Set<string>();
  const done: FileRow[] = [];
  try {
    for (const e of entries) {
      throwIfAborted(req);
      const id = newId();
      const name = dedupeName(e.name, used);
      // 解压出的无后缀文件同样按内容判定类型
      const em = mimeOf(name, null);
      const entryMime = needsSniff(name, em) ? sniffBytes(e.data.subarray(0, SNIFF_HEAD)).mime : em;
      await putObject(id, e.data, entryMime);
      const ins = (await sql`
        INSERT INTO file_meta (id, name, mime, size, folder, parts)
        VALUES (${id}, ${name}, ${entryMime}, ${e.data.length}, ${folderId}, ${null})
        RETURNING id, name, mime, size, created_at, fav, deleted_at, folder, parts
      `) as FileRow[];
      done.push(ins[0]!);
    }
  } catch (e) {
    for (const d of done) {
      await sql`DELETE FROM file_meta WHERE id = ${d.id}`;
      try { await s3.delete(d.id); } catch {}
    }
    await sql`DELETE FROM folders WHERE id = ${folderId}`;
    return Response.json({ error: "解压失败，已回滚：" + (e instanceof Error ? e.message : "稍后再试") }, { status: 500 });
  }
  return Response.json({
    ok: true,
    folder: { id: folderId, name: folderName },
    files: done.map(fileOut),
  });
}


// ---------- 标签 / 文件去重 ----------
async function handleTags(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { fileId?: string; tags?: unknown };
  const fileId = (body.fileId ?? "").trim();
  if (!ID_RE.test(fileId)) return Response.json({ error: "文件不存在" }, { status: 404 });
  if (await fileLockedFor(req, fileId))
    return Response.json({ error: "这个文件在上锁文件夹里，先解锁再操作" }, { status: 403 });
  const seen = new Set<string>(); const tags: string[] = [];
  if (Array.isArray(body.tags)) for (const t of body.tags) {
    const v = String(t).trim().replace(/\s+/g, " ").slice(0, 20);
    if (v && !seen.has(v)) { seen.add(v); tags.push(v); }
    if (tags.length >= 10) break;
  }
  const rows = (await sql`UPDATE file_meta SET tags = ${JSON.stringify(tags)} WHERE id = ${fileId} RETURNING id`) as { id: string }[];
  if (!rows.length) return Response.json({ error: "文件不存在" }, { status: 404 });
  return Response.json({ ok: true, tags });
}

// 去重扫描：只比大小相同的文件，逐个流式算 SHA-256（分片文件逐片读）。
// 单文件 >100MB 或本次已校验总量 >500MB 的同大小文件不算哈希，单独列「未校验」，绝不误判为重复。
// 上锁文件夹（无论是否已解锁）整组跳过，不暴露文件名；回收站文件不参与。
const DEDUPE_FILE_CAP = 100 * 1024 * 1024;
const DEDUPE_TOTAL_CAP = 500 * 1024 * 1024;
async function hashFileRow(f: FileRow): Promise<string> {
  const hasher = new Bun.CryptoHasher("sha256");
  const parts = parseParts(f.parts);
  const keys = parts ? parts.map((x) => x.key) : [f.id];
  for (const key of keys) {
    let stream: ReadableStream<Uint8Array>;
    if (!parts && f.storage === "blomp") {
      const cfg = await loadBlompCfg();
      if (!cfg) throw new Error("Blomp 仓库未配置");
      const r = await blompFetch(cfg, "GET", key);
      if (!r.ok || !r.body) throw new Error("从 Blomp 读取失败");
      stream = r.body as ReadableStream<Uint8Array>;
    } else {
      stream = s3.file(key).stream();
    }
    const reader = stream.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) hasher.update(value);
    }
  }
  return hasher.digest("hex");
}
async function handleDedupeScan(req: Request): Promise<Response> {
  const [files, folders] = await Promise.all([listFiles(), listFolders()]);
  const lockedIds = new Set(folders.filter((fo) => fo.pw_hash).map((fo) => fo.id));
  const folderName = new Map(folders.map((fo) => [fo.id, fo.name]));
  const active = files.filter((f) => !f.deleted_at);
  const skippedLocked = active.filter((f) => f.folder && lockedIds.has(f.folder)).length;
  const pool = active.filter((f) => !f.folder || !lockedIds.has(f.folder));
  const bySize = new Map<number, FileRow[]>();
  for (const f of pool) {
    const sz = Number(f.size);
    const arr = bySize.get(sz) || []; arr.push(f); bySize.set(sz, arr);
  }
  const candidates = [...bySize.entries()].filter(([, a]) => a.length > 1)
    .sort((a, b) => a[0] - b[0]);
  type Out = { id: string; name: string; folder: string; folderName: string; created: number; fav: boolean; tags: string[]; keep: boolean };
  const toOut = (f: FileRow, keep: boolean): Out => ({
    id: f.id, name: f.name, folder: f.folder || "",
    folderName: f.folder ? (folderName.get(f.folder) || "文件夹") : "未分类",
    created: new Date(f.created_at).getTime(), fav: !!f.fav, tags: parseTags(f.tags), keep,
  });
  // 保留规则：在文件夹里的优先 > 已收藏优先 > 上传最早优先
  const keepOf = (arr: FileRow[]): string => [...arr].sort((a, b) =>
    (Number(!!b.folder) - Number(!!a.folder)) ||
    (Number(!!b.fav) - Number(!!a.fav)) ||
    (new Date(a.created_at).getTime() - new Date(b.created_at).getTime()))[0]!.id;
  const groups: { size: number; hash: string; files: Out[] }[] = [];
  const unverified: { size: number; reason: string; files: Out[] }[] = [];
  let hashedBytes = 0, hashedFiles = 0;
  for (const [size, arr] of candidates) {
    if (size > DEDUPE_FILE_CAP || hashedBytes + size * arr.length > DEDUPE_TOTAL_CAP) {
      const keep = keepOf(arr);
      unverified.push({ size, reason: size > DEDUPE_FILE_CAP ? "单文件超过 100MB，未算哈希" : "本次校验总量已达 500MB 上限，未算哈希",
        files: arr.map((f) => toOut(f, f.id === keep)) });
      continue;
    }
    const byHash = new Map<string, FileRow[]>();
    for (const f of arr) {
      try {
        const h = await hashFileRow(f);
        hashedBytes += size; hashedFiles++;
        const g = byHash.get(h) || []; g.push(f); byHash.set(h, g);
      } catch {
        unverified.push({ size, reason: "读取失败，未校验", files: [toOut(f, false)] });
      }
    }
    for (const [hash, g] of byHash) {
      if (g.length < 2) continue;
      const keep = keepOf(g);
      groups.push({ size, hash: hash.slice(0, 12),
        files: [...g].sort((a, b) => Number(b.id === keep) - Number(a.id === keep)).map((f) => toOut(f, f.id === keep)) });
    }
  }
  groups.sort((a, b) => b.size - a.size);
  const dupCount = groups.reduce((n, g) => n + g.files.length - 1, 0);
  const reclaim = groups.reduce((n, g) => n + g.size * (g.files.length - 1), 0);
  return Response.json({ ok: true, scanned: pool.length, skippedLocked, hashedFiles,
    groups, unverified, dupCount, reclaim });
}

// ---------- 联系人备份 ----------
type ContactRow = {
  id: string; name: string; phones: string; emails: string; org: string; note: string;
};
function contactOut(r: ContactRow) {
  let phones: string[] = [], emails: string[] = [];
  try { phones = JSON.parse(r.phones); } catch {}
  try { emails = JSON.parse(r.emails); } catch {}
  return { id: r.id, name: r.name, phones, emails, org: r.org, note: r.note };
}
function cleanStrList(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.map((x) => String(x).trim().slice(0, 200)).filter(Boolean).slice(0, 20);
}
async function handleContactsList(): Promise<Response> {
  const rows = (await sql`
    SELECT id, name, phones, emails, org, note FROM contacts ORDER BY name ASC, created_at ASC
  `) as ContactRow[];
  return Response.json({ contacts: rows.map(contactOut) });
}
async function handleContactSave(req: Request): Promise<Response> {
  const b = (await req.json().catch(() => ({}))) as Record<string, unknown>;
  const name = String(b.name ?? "").trim().slice(0, 200);
  const phones = cleanStrList(b.phones);
  const emails = cleanStrList(b.emails);
  const org = String(b.org ?? "").trim().slice(0, 200);
  const note = String(b.note ?? "").trim().slice(0, 2000);
  if (!name && !phones.length) return Response.json({ error: "至少填姓名或电话" }, { status: 400 });
  const idRaw = typeof b.id === "string" ? b.id.trim() : "";
  if (idRaw) {
    if (!ID_RE.test(idRaw)) return Response.json({ error: "联系人不存在" }, { status: 404 });
    const rows = (await sql`
      UPDATE contacts SET name = ${name}, phones = ${JSON.stringify(phones)},
        emails = ${JSON.stringify(emails)}, org = ${org}, note = ${note}, updated_at = now()
      WHERE id = ${idRaw} RETURNING id, name, phones, emails, org, note
    `) as ContactRow[];
    if (!rows.length) return Response.json({ error: "联系人不存在" }, { status: 404 });
    return Response.json({ ok: true, contact: contactOut(rows[0]!) });
  }
  const id = newId();
  const rows = (await sql`
    INSERT INTO contacts (id, name, phones, emails, org, note)
    VALUES (${id}, ${name}, ${JSON.stringify(phones)}, ${JSON.stringify(emails)}, ${org}, ${note})
    RETURNING id, name, phones, emails, org, note
  `) as ContactRow[];
  return Response.json({ ok: true, contact: contactOut(rows[0]!) });
}
async function handleContactDelete(req: Request): Promise<Response> {
  const b = (await req.json().catch(() => ({}))) as { id?: string };
  const id = (b.id ?? "").trim();
  if (!ID_RE.test(id)) return Response.json({ error: "联系人不存在" }, { status: 404 });
  await sql`DELETE FROM contacts WHERE id = ${id}`;
  return Response.json({ ok: true });
}
async function handleContactsImport(req: Request): Promise<Response> {
  const b = (await req.json().catch(() => ({}))) as { contacts?: unknown };
  if (!Array.isArray(b.contacts)) return Response.json({ error: "格式不对" }, { status: 400 });
  const incoming = b.contacts.slice(0, 5000);
  const existing = (await sql`SELECT name, phones FROM contacts`) as { name: string; phones: string }[];
  const seen = new Set<string>();
  for (const r of existing) {
    let ph: string[] = [];
    try { ph = JSON.parse(r.phones); } catch {}
    seen.add(r.name + "|" + (ph[0] ?? ""));
  }
  let added = 0, skipped = 0;
  for (const raw of incoming) {
    const c = (raw ?? {}) as Record<string, unknown>;
    const name = String(c.name ?? "").trim().slice(0, 200);
    const phones = cleanStrList(c.phones);
    const emails = cleanStrList(c.emails);
    const org = String(c.org ?? "").trim().slice(0, 200);
    const note = String(c.note ?? "").trim().slice(0, 2000);
    if (!name && !phones.length && !emails.length) { skipped++; continue; }
    const key = name + "|" + (phones[0] ?? "");
    if (seen.has(key)) { skipped++; continue; }
    seen.add(key);
    await sql`
      INSERT INTO contacts (id, name, phones, emails, org, note)
      VALUES (${newId()}, ${name}, ${JSON.stringify(phones)}, ${JSON.stringify(emails)}, ${org}, ${note})
    `;
    added++;
  }
  return Response.json({ ok: true, added, skipped });
}
function vcfEscape(v: string): string {
  return v.replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/,/g, "\\,").replace(/;/g, "\\;");
}
async function handleContactsExport(): Promise<Response> {
  const rows = (await sql`
    SELECT id, name, phones, emails, org, note FROM contacts ORDER BY name ASC
  `) as ContactRow[];
  const cards = rows.map((r) => {
    const c = contactOut(r);
    const lines = ["BEGIN:VCARD", "VERSION:3.0", "FN:" + vcfEscape(c.name || "（无姓名）")];
    for (const ph of c.phones) lines.push("TEL;TYPE=CELL:" + ph);
    for (const em of c.emails) lines.push("EMAIL:" + em);
    if (c.org) lines.push("ORG:" + vcfEscape(c.org));
    if (c.note) lines.push("NOTE:" + vcfEscape(c.note));
    lines.push("END:VCARD");
    return lines.join("\r\n");
  });
  return new Response(cards.join("\r\n") + "\r\n", {
    headers: {
      ...SEC_HEADERS,
      "content-type": "text/vcard; charset=utf-8",
      "content-disposition": "attachment; filename=\"contacts.vcf\"",
      "cache-control": "no-store",
    },
  });
}

// ---------- 密码保管器（服务器只存密文与盐，看不到明文和主密码） ----------
type VaultMeta = { salt: string; iterations: number; checkIv: string; checkCt: string };
async function loadVaultMeta(): Promise<VaultMeta | null> {
  const rows = (await sql`SELECT value FROM site_config WHERE key = 'vault_meta'`) as { value: string }[];
  if (!rows.length) return null;
  try { return JSON.parse(rows[0]!.value) as VaultMeta; } catch { return null; }
}
function validVaultMeta(m: unknown): VaultMeta | null {
  const o = (m ?? {}) as Record<string, unknown>;
  const salt = String(o.salt ?? ""), checkIv = String(o.checkIv ?? ""), checkCt = String(o.checkCt ?? "");
  const iterations = Number(o.iterations);
  if (!/^[A-Za-z0-9+/=]{8,128}$/.test(salt)) return null;
  if (!/^[A-Za-z0-9+/=]{8,128}$/.test(checkIv)) return null;
  if (!/^[A-Za-z0-9+/=]{8,512}$/.test(checkCt)) return null;
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 2000000) return null;
  return { salt, iterations, checkIv, checkCt };
}
async function handleVaultMeta(): Promise<Response> {
  const meta = await loadVaultMeta();
  if (!meta) return Response.json({ exists: false });
  return Response.json({ exists: true, ...meta });
}
async function handleVaultSetup(req: Request): Promise<Response> {
  if (await loadVaultMeta())
    return Response.json({ error: "保管器已存在，如需恢复请用导入备份" }, { status: 409 });
  const meta = validVaultMeta(await req.json().catch(() => ({})));
  if (!meta) return Response.json({ error: "参数不对" }, { status: 400 });
  await sql`
    INSERT INTO site_config (key, value) VALUES ('vault_meta', ${JSON.stringify(meta)})
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
  `;
  return Response.json({ ok: true });
}
async function handleVaultList(): Promise<Response> {
  const rows = (await sql`
    SELECT id, iv, ciphertext FROM vault_items ORDER BY updated_at DESC
  `) as { id: string; iv: string; ciphertext: string }[];
  return Response.json({ items: rows });
}
async function handleVaultSave(req: Request): Promise<Response> {
  if (!(await loadVaultMeta())) return Response.json({ error: "保管器还没创建" }, { status: 400 });
  const b = (await req.json().catch(() => ({}))) as { id?: string; iv?: string; ciphertext?: string };
  const iv = String(b.iv ?? ""), ciphertext = String(b.ciphertext ?? "");
  if (!/^[A-Za-z0-9+/=]{8,128}$/.test(iv) || !/^[A-Za-z0-9+/=]{8,65536}$/.test(ciphertext))
    return Response.json({ error: "密文格式不对" }, { status: 400 });
  const idRaw = typeof b.id === "string" ? b.id.trim() : "";
  if (idRaw) {
    if (!ID_RE.test(idRaw)) return Response.json({ error: "记录不存在" }, { status: 404 });
    const rows = (await sql`
      UPDATE vault_items SET iv = ${iv}, ciphertext = ${ciphertext}, updated_at = now()
      WHERE id = ${idRaw} RETURNING id
    `) as { id: string }[];
    if (!rows.length) return Response.json({ error: "记录不存在" }, { status: 404 });
    return Response.json({ ok: true, id: idRaw });
  }
  const id = newId();
  await sql`INSERT INTO vault_items (id, iv, ciphertext) VALUES (${id}, ${iv}, ${ciphertext})`;
  return Response.json({ ok: true, id });
}
async function handleVaultDelete(req: Request): Promise<Response> {
  const b = (await req.json().catch(() => ({}))) as { id?: string };
  const id = (b.id ?? "").trim();
  if (!ID_RE.test(id)) return Response.json({ error: "记录不存在" }, { status: 404 });
  await sql`DELETE FROM vault_items WHERE id = ${id}`;
  return Response.json({ ok: true });
}
async function handleVaultExport(): Promise<Response> {
  const meta = await loadVaultMeta();
  if (!meta) return Response.json({ error: "保管器还没创建" }, { status: 400 });
  const items = (await sql`
    SELECT id, iv, ciphertext FROM vault_items ORDER BY created_at ASC
  `) as { id: string; iv: string; ciphertext: string }[];
  const body = JSON.stringify(
    { app: "prisma-drive-vault", version: 1, exportedAt: new Date().toISOString(), meta, items },
    null, 2,
  );
  return new Response(body, {
    headers: {
      ...SEC_HEADERS,
      "content-type": "application/json; charset=utf-8",
      "content-disposition": "attachment; filename=\"vault-backup.json\"",
      "cache-control": "no-store",
    },
  });
}
async function handleVaultImport(req: Request): Promise<Response> {
  const b = (await req.json().catch(() => ({}))) as { meta?: unknown; items?: unknown };
  const meta = validVaultMeta(b.meta);
  if (!meta || !Array.isArray(b.items) || b.items.length > 5000)
    return Response.json({ error: "备份文件格式不对" }, { status: 400 });
  const items: { id: string; iv: string; ciphertext: string }[] = [];
  for (const raw of b.items) {
    const o = (raw ?? {}) as Record<string, unknown>;
    const iv = String(o.iv ?? ""), ciphertext = String(o.ciphertext ?? "");
    if (!/^[A-Za-z0-9+/=]{8,128}$/.test(iv) || !/^[A-Za-z0-9+/=]{8,65536}$/.test(ciphertext))
      return Response.json({ error: "备份文件里有损坏的记录" }, { status: 400 });
    items.push({ id: newId(), iv, ciphertext });
  }
  await sql`DELETE FROM vault_items`;
  await sql`
    INSERT INTO site_config (key, value) VALUES ('vault_meta', ${JSON.stringify(meta)})
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
  `;
  for (const it of items) {
    await sql`INSERT INTO vault_items (id, iv, ciphertext) VALUES (${it.id}, ${it.iv}, ${it.ciphertext})`;
  }
  return Response.json({ ok: true, count: items.length });
}

// 忘记主密码：端到端加密无法恢复，只能清空重设。
// 必须输入云盘登录密码确认（路由层已校验登录态，这里再验一次密码防误触/借用已登录设备），
// 错密码复用 loginFails 限速：同 IP 错 10 次锁 10 分钟，每次失败再延迟 0.5 秒防爆破。
// 只删密文与 meta，不提供任何绕过加密查看旧记录的后门。
async function handleVaultReset(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { password?: string };
  const ip = clientIp(req) + ":vault-reset";
  const rec = loginFails.get(ip);
  if (rec && rec.until > Date.now())
    return Response.json({ error: "密码错太多次了，请 10 分钟后再试" }, { status: 429 });
  if (!adminPwHash || hashPassword(String(body.password ?? "")) !== adminPwHash) {
    const count = (rec?.count ?? 0) + 1;
    loginFails.set(ip, { count, until: count >= 10 ? Date.now() + 10 * 60 * 1000 : 0 });
    await Bun.sleep(500);
    return Response.json({ error: "云盘登录密码不对，未清空" }, { status: 403 });
  }
  loginFails.delete(ip);
  await sql`DELETE FROM vault_items`;
  await sql`DELETE FROM site_config WHERE key = 'vault_meta'`;
  return Response.json({ ok: true });
}


// ---------- 备份与恢复 ----------
// 导出：登录态之外再验登录密码（限速同保管器重置）；返回清单/结构/联系人/保管器密文，
// 不含文件本体、不含明文密码、不含任何密码哈希；上锁文件夹只记名字，里面文件不进清单。
// 备份包加密在浏览器端完成，服务器不见备份密码。
async function verifyLoginPw(req: Request, password: unknown, scope: string): Promise<Response | null> {
  const ip = clientIp(req) + ":" + scope;
  const rec = loginFails.get(ip);
  if (rec && rec.until > Date.now())
    return Response.json({ error: "密码错太多次了，请 10 分钟后再试" }, { status: 429 });
  if (!adminPwHash || hashPassword(String(password ?? "")) !== adminPwHash) {
    const count = (rec?.count ?? 0) + 1;
    loginFails.set(ip, { count, until: count >= 10 ? Date.now() + 10 * 60 * 1000 : 0 });
    await Bun.sleep(500);
    return Response.json({ error: "云盘登录密码不对" }, { status: 403 });
  }
  loginFails.delete(ip);
  return null;
}
async function handleBackupExport(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { password?: string };
  const bad = await verifyLoginPw(req, body.password, "backup-export");
  if (bad) return bad;
  const folders = await listFolders();
  const lockedIds = new Set(folders.filter((f) => f.pw_hash).map((f) => f.id));
  const folderName = new Map(folders.map((f) => [f.id, f.name]));
  const files = await listFiles();
  const visible = files.filter((f) => !(f.folder && lockedIds.has(f.folder)));
  const contactRows = (await sql`
    SELECT id, name, phones, emails, org, note FROM contacts ORDER BY name ASC
  `) as ContactRow[];
  const contacts = contactRows.map(contactOut);
  const cards = contacts.map((c) => {
    const lines = ["BEGIN:VCARD", "VERSION:3.0", "FN:" + vcfEscape(c.name || "（无姓名）")];
    for (const ph of c.phones) lines.push("TEL;TYPE=CELL:" + ph);
    for (const em of c.emails) lines.push("EMAIL:" + em);
    if (c.org) lines.push("ORG:" + vcfEscape(c.org));
    if (c.note) lines.push("NOTE:" + vcfEscape(c.note));
    lines.push("END:VCARD");
    return lines.join("\r\n");
  });
  const vaultMeta = await loadVaultMeta();
  const vaultItems = vaultMeta
    ? ((await sql`SELECT id, iv, ciphertext FROM vault_items ORDER BY created_at ASC`) as
        { id: string; iv: string; ciphertext: string }[])
    : [];
  return Response.json({
    app: "prisma-drive-backup-payload",
    version: 1,
    exportedAt: new Date().toISOString(),
    readme: "私人云盘备份包：含文件清单、文件夹结构、标签收藏、联系人和密码保管器密文，不含文件本体与明文密码。" +
      "恢复：在云盘菜单「备份与恢复」选此文件、输备份密码预览后确认写入。" +
      "保管器记录仍需原主密码解锁，主密码忘了无法恢复。" +
      "上锁文件夹只记名字，恢复后为未上锁，请重新设置密码。",
    folders: folders.map((f) => ({ id: f.id, name: f.name, locked: !!f.pw_hash, createdAt: f.created_at })),
    files: visible.map((f) => ({
      id: f.id, name: f.name, mime: f.mime, size: Number(f.size), createdAt: f.created_at,
      fav: !!f.fav, deletedAt: f.deleted_at, folderId: f.folder,
      folderName: f.folder ? (folderName.get(f.folder) ?? null) : null,
      tags: parseTags(f.tags), chunked: !!parseParts(f.parts),
    })),
    lockedFilesExcluded: files.length - visible.length,
    contacts,
    contactsVcf: cards.length ? cards.join("\r\n") + "\r\n" : "",
    vault: vaultMeta ? { meta: vaultMeta, items: vaultItems } : null,
  }, { headers: { "cache-control": "no-store" } });
}
type BackupPayload = {
  folders?: unknown; files?: unknown; contacts?: unknown;
  vault?: { meta?: unknown; items?: unknown } | null;
};
function validBackup(b: unknown): BackupPayload | null {
  const o = (b ?? {}) as Record<string, unknown>;
  if (o.app !== "prisma-drive-backup-payload") return null;
  if (!Array.isArray(o.folders) || o.folders.length > 1000) return null;
  if (!Array.isArray(o.files) || o.files.length > 50000) return null;
  if (!Array.isArray(o.contacts) || o.contacts.length > 5000) return null;
  return o as BackupPayload;
}
function backupFolders(b: BackupPayload): { id: string; name: string; locked: boolean }[] {
  return (b.folders as unknown[]).map((raw) => {
    const o = (raw ?? {}) as Record<string, unknown>;
    return { id: String(o.id ?? ""), name: String(o.name ?? "").trim().slice(0, 200), locked: !!o.locked };
  }).filter((f) => f.name);
}
function backupFiles(b: BackupPayload) {
  return (b.files as unknown[]).map((raw) => {
    const o = (raw ?? {}) as Record<string, unknown>;
    return {
      name: String(o.name ?? "").slice(0, 500), size: Number(o.size ?? -1),
      fav: !!o.fav, deletedAt: o.deletedAt ? String(o.deletedAt) : null,
      folderName: o.folderName ? String(o.folderName).slice(0, 200) : null,
      tags: Array.isArray(o.tags) ? o.tags.map((t) => String(t).trim().slice(0, 20)).filter(Boolean).slice(0, 10) : [],
    };
  }).filter((f) => f.name && f.size >= 0);
}
async function backupPlan(b: BackupPayload) {
  const folders = await listFolders();
  const existingNames = new Set(folders.map((f) => f.name));
  const bFolders = backupFolders(b);
  const bFiles = backupFiles(b);
  const files = await listFiles();
  const fileKey = (name: string, size: number) => name + "|" + size;
  const existingKeys = new Set(files.map((f) => fileKey(f.name, Number(f.size))));
  const matched = bFiles.filter((f) => existingKeys.has(fileKey(f.name, f.size))).length;
  const contactRows = (await sql`SELECT name, phones FROM contacts`) as { name: string; phones: string }[];
  const seenContacts = new Set<string>();
  for (const r of contactRows) {
    let ph: string[] = [];
    try { ph = JSON.parse(r.phones); } catch {}
    seenContacts.add(r.name + "|" + (ph[0] ?? ""));
  }
  let contactAdd = 0, contactSkip = 0;
  for (const raw of b.contacts as unknown[]) {
    const c = (raw ?? {}) as Record<string, unknown>;
    const name = String(c.name ?? "").trim().slice(0, 200);
    const phones = cleanStrList(c.phones);
    if (!name && !phones.length) { contactSkip++; continue; }
    if (seenContacts.has(name + "|" + (phones[0] ?? ""))) contactSkip++;
    else contactAdd++;
  }
  const vaultMeta = await loadVaultMeta();
  const bVaultMeta = b.vault ? validVaultMeta(b.vault.meta) : null;
  const bVaultItems = b.vault && Array.isArray(b.vault.items) ? b.vault.items : [];
  let vaultNote = "备份里没有保管器";
  if (bVaultMeta) {
    if (!vaultMeta) vaultNote = "当前没有保管器，将整包恢复（仍需原主密码解锁）";
    else if (vaultMeta.salt === bVaultMeta.salt) vaultNote = "与当前保管器同源，只补缺失记录，不覆盖";
    else vaultNote = "与当前保管器不是同一个，将跳过不覆盖（如需换回先清空当前保管器再恢复）";
  }
  const warnings: string[] = [];
  if (bFolders.some((f) => f.locked && !existingNames.has(f.name)))
    warnings.push("备份里的上锁文件夹恢复后为未上锁，请重新设置密码");
  if (bFiles.length - matched > 0)
    warnings.push("清单里有 " + (bFiles.length - matched) + " 个文件本体不在当前云盘，只保留清单记录，无法凭备份包找回本体");
  return {
    folders: { total: bFolders.length, create: bFolders.filter((f) => !existingNames.has(f.name)).length,
      existing: bFolders.filter((f) => existingNames.has(f.name)).length },
    files: { total: bFiles.length, matched, missing: bFiles.length - matched },
    tags: new Set(bFiles.flatMap((f) => f.tags)).size,
    favs: bFiles.filter((f) => f.fav).length,
    contacts: { total: (b.contacts as unknown[]).length, add: contactAdd, skip: contactSkip },
    vault: { total: bVaultItems.length, note: vaultNote },
    warnings,
  };
}
async function handleBackupPreview(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { backup?: unknown };
  const b = validBackup(body.backup);
  if (!b) return Response.json({ error: "备份内容格式不对" }, { status: 400 });
  return Response.json(await backupPlan(b));
}
async function handleBackupRestore(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { password?: string; backup?: unknown };
  const bad = await verifyLoginPw(req, body.password, "backup-restore");
  if (bad) return bad;
  const b = validBackup(body.backup);
  if (!b) return Response.json({ error: "备份内容格式不对" }, { status: 400 });
  // 文件夹：按名字复用已有，缺失新建（恢复为未上锁，不带旧密码哈希）
  const folders = await listFolders();
  const byName = new Map(folders.map((f) => [f.name, f.id]));
  let foldersCreated = 0;
  for (const bf of backupFolders(b)) {
    if (byName.has(bf.name)) continue;
    const id = newId();
    await sql`INSERT INTO folders (id, name) VALUES (${id}, ${bf.name})`;
    byName.set(bf.name, id);
    foldersCreated++;
  }
  // 文件：只给现有文件（同名同大小）恢复标签/收藏/所在文件夹，绝不建假记录、不动本体；
  // 已上锁文件夹里的现有文件不参与，避免绕过锁改元数据。
  const lockedIds = new Set(folders.filter((f) => f.pw_hash).map((f) => f.id));
  const files = await listFiles();
  const byKey = new Map<string, FileRow[]>();
  for (const f of files) {
    if (f.folder && lockedIds.has(f.folder)) continue;
    const k = f.name + "|" + Number(f.size);
    byKey.set(k, [...(byKey.get(k) ?? []), f]);
  }
  let filesRestored = 0;
  for (const bf of backupFiles(b)) {
    const candidates = byKey.get(bf.name + "|" + bf.size);
    if (!candidates || !candidates.length) continue;
    const target = candidates.shift()!;
    const destFolder = bf.folderName ? (byName.get(bf.folderName) ?? null) : null;
    await sql`
      UPDATE file_meta SET fav = ${bf.fav}, tags = ${JSON.stringify(bf.tags)}, folder = ${destFolder}
      WHERE id = ${target.id}
    `;
    filesRestored++;
  }
  // 联系人：缺失才新增，重复跳过，不删不覆盖
  const contactRows = (await sql`SELECT name, phones FROM contacts`) as { name: string; phones: string }[];
  const seenContacts = new Set<string>();
  for (const r of contactRows) {
    let ph: string[] = [];
    try { ph = JSON.parse(r.phones); } catch {}
    seenContacts.add(r.name + "|" + (ph[0] ?? ""));
  }
  let contactsAdded = 0;
  for (const raw of b.contacts as unknown[]) {
    const c = (raw ?? {}) as Record<string, unknown>;
    const name = String(c.name ?? "").trim().slice(0, 200);
    const phones = cleanStrList(c.phones);
    const emails = cleanStrList(c.emails);
    const org = String(c.org ?? "").trim().slice(0, 200);
    const note = String(c.note ?? "").trim().slice(0, 2000);
    if (!name && !phones.length && !emails.length) continue;
    const key = name + "|" + (phones[0] ?? "");
    if (seenContacts.has(key)) continue;
    seenContacts.add(key);
    await sql`
      INSERT INTO contacts (id, name, phones, emails, org, note)
      VALUES (${newId()}, ${name}, ${JSON.stringify(phones)}, ${JSON.stringify(emails)}, ${org}, ${note})
    `;
    contactsAdded++;
  }
  // 保管器：没有才整包恢复；同源只补缺失密文；异源跳过，绝不覆盖现有记录
  let vaultNote = "无备份记录";
  const bVaultMeta = b.vault ? validVaultMeta(b.vault.meta) : null;
  const bVaultItems = b.vault && Array.isArray(b.vault.items) ? b.vault.items.slice(0, 5000) : [];
  if (bVaultMeta) {
    const vaultMeta = await loadVaultMeta();
    const validItems: { iv: string; ciphertext: string }[] = [];
    for (const raw of bVaultItems) {
      const o = (raw ?? {}) as Record<string, unknown>;
      const iv = String(o.iv ?? ""), ciphertext = String(o.ciphertext ?? "");
      if (/^[A-Za-z0-9+/=]{8,128}$/.test(iv) && /^[A-Za-z0-9+/=]{8,65536}$/.test(ciphertext))
        validItems.push({ iv, ciphertext });
    }
    if (!vaultMeta) {
      await sql`
        INSERT INTO site_config (key, value) VALUES ('vault_meta', ${JSON.stringify(bVaultMeta)})
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
      `;
      for (const it of validItems)
        await sql`INSERT INTO vault_items (id, iv, ciphertext) VALUES (${newId()}, ${it.iv}, ${it.ciphertext})`;
      vaultNote = "已恢复 " + validItems.length + " 条（用原主密码解锁）";
    } else if (vaultMeta.salt === bVaultMeta.salt) {
      const existing = (await sql`SELECT ciphertext FROM vault_items`) as { ciphertext: string }[];
      const seenCt = new Set(existing.map((r) => r.ciphertext));
      let added = 0;
      for (const it of validItems) {
        if (seenCt.has(it.ciphertext)) continue;
        seenCt.add(it.ciphertext);
        await sql`INSERT INTO vault_items (id, iv, ciphertext) VALUES (${newId()}, ${it.iv}, ${it.ciphertext})`;
        added++;
      }
      vaultNote = "同源补回 " + added + " 条";
    } else {
      vaultNote = "与当前保管器不同源，已跳过未覆盖";
    }
  }
  return Response.json({ ok: true, foldersCreated, filesRestored, contactsAdded, vaultNote });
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
      // 桌面图标与 manifest 不含隐私，未登录也可访问（加到主屏幕时系统要来取）
      if ((req.method === "GET" || req.method === "HEAD") && path === "/icon.png")
        return new Response(ICON_BYTES, {
          headers: { "content-type": "image/png", "cache-control": "public, max-age=604800, immutable" },
        });
      if ((req.method === "GET" || req.method === "HEAD") && path === "/manifest.webmanifest")
        return Response.json(
          {
            name: "我的云盘",
            short_name: "我的云盘",
            start_url: "/",
            display: "standalone",
            background_color: "#eef4ff",
            theme_color: "#2563eb",
            icons: [{ src: "/icon.png", sizes: "512x512", type: "image/png", purpose: "any" }],
          },
          { headers: { "content-type": "application/manifest+json", "cache-control": "public, max-age=86400" } },
        );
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

      if (req.method === "GET" && path === "/") return await renderHome(req, url);
      if (req.method === "POST" && path === "/change-password") return await handleChangePassword(req);
      if (req.method === "GET" && path === "/storage/config") return await handleStorageConfigGet();
      if (req.method === "POST" && path === "/storage/config") return await handleStorageConfigSave(req);
      if (req.method === "POST" && path === "/storage/test") return await handleStorageTest(req);
      if (req.method === "POST" && path === "/upload") return await handleUpload(req);
      if (req.method === "POST" && path === "/upload-url") return await handleUploadUrl(req);
      if (req.method === "POST" && path === "/complete") return await handleComplete(req);
      if (req.method === "POST" && path === "/blomp-mp/start") return await handleBlompMpStart(req);
      if (req.method === "POST" && path === "/blomp-mp/part-url") return await handleBlompMpPartUrl(req);
      if (req.method === "POST" && path === "/blomp-mp/part") return await handleBlompMpPart(req);
      if (req.method === "POST" && path === "/blomp-mp/complete") return await handleBlompMpComplete(req);
      if (req.method === "POST" && path === "/blomp-mp/abort") return await handleBlompMpAbort(req);
      if (req.method === "POST" && path === "/complete-chunked") return await handleCompleteChunked(req);
      if (req.method === "POST" && path === "/chunk-cleanup") return await handleChunkCleanup(req);
      if (req.method === "GET" && path.startsWith("/parts/")) return await handleParts(path.slice(7), req);
      if ((req.method === "GET" || req.method === "HEAD") && path.startsWith("/view/"))
        return await handleFile(path.slice(6), req, true);
      if ((req.method === "GET" || req.method === "HEAD") && path.startsWith("/download/"))
        return await handleFile(path.slice(10), req, false);
      if (req.method === "POST" && path.startsWith("/delete/")) return await handleDelete(path.slice(8), req);
      if (req.method === "POST" && path.startsWith("/restore/")) return await handleRestore(path.slice(9), req);
      if (req.method === "POST" && path.startsWith("/purge/")) return await handlePurge(path.slice(7), req);
      if (req.method === "POST" && path.startsWith("/fav/")) return await handleFav(path.slice(5), req);
      if (req.method === "POST" && path === "/folder/create") return await handleFolderCreate(req);
      if (req.method === "POST" && path === "/folder/rename") return await handleFolderRename(req);
      if (req.method === "POST" && path === "/folder/delete") return await handleFolderDelete(req);
      if (req.method === "POST" && path === "/folder/password") return await handleFolderPassword(req);
      if (req.method === "POST" && path === "/folder/unlock") return await handleFolderUnlock(req);
      if (req.method === "POST" && path === "/move") return await handleMove(req);
      if (req.method === "POST" && path === "/copy") return await handleCopy(req);
      if (req.method === "POST" && path === "/folder/copy") return await handleFolderCopy(req);
      if (req.method === "POST" && path === "/rename") return await handleRename(req);
      if (req.method === "POST" && path === "/text/create") return await handleTextCreate(req);
      if (req.method === "GET" && path.startsWith("/text/")) return await handleTextGet(req, path.slice(6));
      if (req.method === "POST" && path === "/text/save") return await handleTextSave(req);
      if (req.method === "GET" && path.startsWith("/office/")) return await handleOfficeGet(req, path.slice(8));
      if (req.method === "POST" && path === "/office/save") return await handleOfficeSave(req);
      if (req.method === "POST" && path === "/zip/create") return await handleZipCreate(req);
      if (req.method === "POST" && path === "/zip/preview") return await handleZipPreview(req);
      if (req.method === "POST" && path === "/zip/extract") return await handleZipExtract(req);
      if (req.method === "POST" && path === "/sniff") return await handleSniff(req);
      if (req.method === "POST" && path === "/tags") return await handleTags(req);
      if (req.method === "POST" && path === "/dedupe/scan") return await handleDedupeScan(req);
      if (req.method === "GET" && path === "/contacts/list") return await handleContactsList();
      if (req.method === "POST" && path === "/contacts/save") return await handleContactSave(req);
      if (req.method === "POST" && path === "/contacts/delete") return await handleContactDelete(req);
      if (req.method === "POST" && path === "/contacts/import") return await handleContactsImport(req);
      if (req.method === "GET" && path === "/contacts/export.vcf") return await handleContactsExport();
      if (req.method === "GET" && path === "/vault/meta") return await handleVaultMeta();
      if (req.method === "POST" && path === "/vault/setup") return await handleVaultSetup(req);
      if (req.method === "GET" && path === "/vault/list") return await handleVaultList();
      if (req.method === "POST" && path === "/vault/save") return await handleVaultSave(req);
      if (req.method === "POST" && path === "/vault/delete") return await handleVaultDelete(req);
      if (req.method === "GET" && path === "/vault/export") return await handleVaultExport();
      if (req.method === "POST" && path === "/vault/import") return await handleVaultImport(req);
      if (req.method === "POST" && path === "/vault/reset") return await handleVaultReset(req);
      if (req.method === "POST" && path === "/backup/export") return await handleBackupExport(req);
      if (req.method === "POST" && path === "/backup/preview") return await handleBackupPreview(req);
      if (req.method === "POST" && path === "/backup/restore") return await handleBackupRestore(req);
      // 旧版分享链接（/f/、/unlock/、/set-file-password/、/set-password）已全部移除，统一 404
      return new Response("Not Found", { status: 404 });
    } catch (e) {
      console.error(e);
      return new Response("服务器出错了，稍后再试", { status: 500 });
    }
  },
});

console.log("私人云盘已启动，端口 " + service.port());
