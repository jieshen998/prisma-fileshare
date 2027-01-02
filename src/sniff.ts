// 无后缀 / application/octet-stream 文件的内容嗅探。
//
// 背景：从 Mac/手机传上来的文件常没有扩展名（如「项目地址2」「项目」），
// 浏览器给的 type 是空或 octet-stream，云盘只认扩展名时就打不开。
// 这里只看文件头字节判定真实类型：魔数优先，其次文本判定（含 GBK/UTF-16）。
// 判定结果回写 file_meta.mime，文件名不动；之后图标/分类/打开方式都按 mime 走。
//
// 安全：嗅探出的 HTML 一律按 text/plain 处理，绝不以 text/html 在云盘域名下
// 内联打开（防文件内脚本借登录态执行）；SVG 保留图片类型，由调用方加 sandbox 头。

export type SniffKind =
  | "text" | "zip" | "office" | "legacy-office" | "pdf"
  | "image" | "video" | "audio" | "archive" | "binary";

export type SniffResult = {
  kind: SniffKind;
  mime: string;
  label: string; // 给用户看的中文类型名
  encoding?: string; // 文本编码（utf-8 / gb18030 / utf-16le / utf-16be）
};

export const OFFICE_MIMES: Record<string, string> = {
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
};
export function officeKindFromMime(mime: string): "docx" | "pptx" | "xlsx" | null {
  for (const [k, v] of Object.entries(OFFICE_MIMES)) if (mime === v) return k as "docx";
  return null;
}

// 真扩展名：无点、点在开头（.gitignore）、后缀带空格/中文都不是扩展名。
// 旧写法 name.split('.').pop() 会把「项目地址2」整名当扩展名。
export function extOf(name: string): string {
  const m = /\.([a-z0-9]{1,10})$/i.exec(name.trim());
  return m && name.trim().length > m[0].length ? m[1]!.toLowerCase() : "";
}

// 是否需要嗅探：mime 是空/octet-stream，或文件名没扩展名（mime 可能也是浏览器瞎猜的）
export function needsSniff(name: string, mime: string): boolean {
  return !mime || mime === "application/octet-stream" || extOf(name) === "";
}

function startsWith(b: Uint8Array, sig: number[], off = 0): boolean {
  if (b.length < off + sig.length) return false;
  for (let i = 0; i < sig.length; i++) if (b[off + i] !== sig[i]) return false;
  return true;
}
function ascii(b: Uint8Array, off: number, len: number): string {
  let s = "";
  for (let i = 0; i < len && off + i < b.length; i++) s += String.fromCharCode(b[off + i]!);
  return s;
}

// ZIP 容器里再分 Office：本地文件头里能看到部件路径（word/ ppt/ xl/）。
// 只扫头部样本；部件不在样本内时退回普通 zip，解压预览仍可用，不误判。
function sniffZip(b: Uint8Array): SniffResult {
  const head = ascii(b, 0, Math.min(b.length, 65536));
  const ooxml = head.includes("[Content_Types].xml");
  if (head.includes("word/document.xml") || (ooxml && head.includes("word/")))
    return { kind: "office", mime: OFFICE_MIMES.docx!, label: "Word 文档（docx）" };
  if (head.includes("ppt/presentation.xml") || (ooxml && head.includes("ppt/")))
    return { kind: "office", mime: OFFICE_MIMES.pptx!, label: "PPT 演示（pptx）" };
  if (head.includes("xl/workbook.xml") || (ooxml && head.includes("xl/")))
    return { kind: "office", mime: OFFICE_MIMES.xlsx!, label: "Excel 表格（xlsx）" };
  return { kind: "zip", mime: "application/zip", label: "ZIP 压缩包" };
}

// 已知扩展名/mime 时不读内容，直接推导类型（与客户端 kind() 口径一致）
export function kindFromNameMime(name: string, mime: string): SniffResult {
  const ext = extOf(name);
  const ok = officeKindFromMime(mime);
  if (ok) return { kind: "office", mime, label: ok.toUpperCase() + " 文档" };
  if (["docx", "pptx", "xlsx"].includes(ext))
    return { kind: "office", mime: OFFICE_MIMES[ext]!, label: ext.toUpperCase() + " 文档" };
  if (["doc", "ppt", "xls"].includes(ext) || mime === "application/msword")
    return { kind: "legacy-office", mime: mime || "application/msword", label: "老格式 Office（doc/xls/ppt）" };
  if (ext === "zip" || mime === "application/zip") return { kind: "zip", mime: "application/zip", label: "ZIP 压缩包" };
  if (["rar", "7z", "gz", "tar"].includes(ext)) return { kind: "archive", mime, label: ext.toUpperCase() + " 压缩包" };
  if (ext === "pdf" || mime === "application/pdf") return { kind: "pdf", mime: "application/pdf", label: "PDF 文档" };
  if (mime.startsWith("image/")) return { kind: "image", mime, label: "图片" };
  if (mime.startsWith("video/")) return { kind: "video", mime, label: "视频" };
  if (mime.startsWith("audio/")) return { kind: "audio", mime, label: "音频" };
  if (mime.startsWith("text/") || ["txt", "md", "log", "csv", "json"].includes(ext))
    return { kind: "text", mime: mime.startsWith("text/") ? mime : "text/plain", label: "文本文件" };
  return { kind: "binary", mime: mime || "application/octet-stream", label: "未知二进制文件" };
}

// 文本判定：无 NUL、控制字符极少，且能按 UTF-8 / GB18030 严格解码。
// 返回解码文本与编码；不是文本返回 null。样本被截断在多字节字符中间时
// 逐字节回退重试，避免把正常中文文本误判成二进制。
export function decodeText(b: Uint8Array): { text: string; encoding: string } | null {
  if (b.length === 0) return { text: "", encoding: "utf-8" };
  if (startsWith(b, [0xff, 0xfe])) {
    try { return { text: new TextDecoder("utf-16le", { fatal: true }).decode(b.subarray(2)), encoding: "utf-16le" }; }
    catch { return null; }
  }
  if (startsWith(b, [0xfe, 0xff])) {
    try { return { text: new TextDecoder("utf-16be", { fatal: true }).decode(b.subarray(2)), encoding: "utf-16be" }; }
    catch { return null; }
  }
  const body = startsWith(b, [0xef, 0xbb, 0xbf]) ? b.subarray(3) : b;
  let ctrl = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body[i]!;
    if (c === 0) return null;
    if ((c < 0x09) || c === 0x0b || c === 0x0c || (c >= 0x0e && c < 0x20) || c === 0x7f) ctrl++;
  }
  if (ctrl / body.length > 0.01) return null;
  for (const enc of ["utf-8", "gb18030"]) {
    for (let trim = 0; trim <= 3 && trim < body.length; trim++) {
      try {
        const text = new TextDecoder(enc, { fatal: true }).decode(
          trim ? body.subarray(0, body.length - trim) : body,
        );
        // GB18030 几乎什么字节都能解出字来：解出大量替换/私用区字符就不算文本
        if (enc === "gb18030") {
          let bad = 0;
          for (const ch of text) {
            const cp = ch.codePointAt(0)!;
            if (cp === 0xfffd || (cp >= 0xe000 && cp <= 0xf8ff)) bad++;
          }
          if (text.length && bad / text.length > 0.02) break;
        }
        return { text, encoding: enc };
      } catch { /* 换 trim / 编码再试 */ }
    }
  }
  return null;
}

export function sniffBytes(b: Uint8Array): SniffResult {
  if (b.length === 0) return { kind: "text", mime: "text/plain", label: "空文本文件", encoding: "utf-8" };
  // ZIP / Office（docx/pptx/xlsx 本质都是 ZIP）
  if (startsWith(b, [0x50, 0x4b, 0x03, 0x04]) || startsWith(b, [0x50, 0x4b, 0x05, 0x06]) || startsWith(b, [0x50, 0x4b, 0x07, 0x08]))
    return sniffZip(b);
  if (ascii(b, 0, 5) === "%PDF-") return { kind: "pdf", mime: "application/pdf", label: "PDF 文档" };
  // 老 Office 二进制（doc/xls/ppt 共用 OLE 容器，无法细分）
  if (startsWith(b, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]))
    return { kind: "legacy-office", mime: "application/msword", label: "老格式 Office（doc/xls/ppt）" };
  // 图片
  if (startsWith(b, [0x89, 0x50, 0x4e, 0x47])) return { kind: "image", mime: "image/png", label: "PNG 图片" };
  if (startsWith(b, [0xff, 0xd8, 0xff])) return { kind: "image", mime: "image/jpeg", label: "JPEG 图片" };
  if (ascii(b, 0, 4) === "GIF8") return { kind: "image", mime: "image/gif", label: "GIF 图片" };
  if (ascii(b, 0, 4) === "RIFF" && ascii(b, 8, 4) === "WEBP") return { kind: "image", mime: "image/webp", label: "WebP 图片" };
  if (ascii(b, 0, 2) === "BM") return { kind: "image", mime: "image/bmp", label: "BMP 图片" };
  // 音视频
  if (ascii(b, 4, 4) === "ftyp") {
    const brand = ascii(b, 8, 4);
    if (/^(M4A|M4B|mp41|mp42|isom|iso2|avc1|dash)/.test(brand) && /^M4[AB]/.test(brand))
      return { kind: "audio", mime: "audio/mp4", label: "M4A 音频" };
    return { kind: "video", mime: brand.startsWith("qt") ? "video/quicktime" : "video/mp4", label: "MP4/MOV 视频" };
  }
  if (startsWith(b, [0x1a, 0x45, 0xdf, 0xa3])) return { kind: "video", mime: "video/x-matroska", label: "MKV/WebM 视频" };
  if (ascii(b, 0, 3) === "ID3" || startsWith(b, [0xff, 0xfb]) || startsWith(b, [0xff, 0xf3]) || startsWith(b, [0xff, 0xf2]))
    return { kind: "audio", mime: "audio/mpeg", label: "MP3 音频" };
  if (ascii(b, 0, 4) === "RIFF" && ascii(b, 8, 4) === "WAVE") return { kind: "audio", mime: "audio/wav", label: "WAV 音频" };
  if (ascii(b, 0, 4) === "OggS") return { kind: "audio", mime: "audio/ogg", label: "OGG 音频" };
  if (ascii(b, 0, 4) === "fLaC") return { kind: "audio", mime: "audio/flac", label: "FLAC 音频" };
  // 其他压缩包：能识别但云盘只支持解 ZIP，明确告知而不是装打不开
  if (startsWith(b, [0x1f, 0x8b])) return { kind: "archive", mime: "application/gzip", label: "GZ 压缩包" };
  if (ascii(b, 0, 4) === "Rar!") return { kind: "archive", mime: "application/vnd.rar", label: "RAR 压缩包" };
  if (startsWith(b, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return { kind: "archive", mime: "application/x-7z-compressed", label: "7Z 压缩包" };
  // 文本（txt/md/csv/json/xml/网址收藏等都归文本，可预览可编辑）
  const t = decodeText(b);
  if (t) {
    const head = t.text.trimStart().slice(0, 512).toLowerCase();
    if (head.startsWith("<svg") || (head.startsWith("<?xml") && head.includes("<svg")))
      return { kind: "image", mime: "image/svg+xml", label: "SVG 图片", encoding: t.encoding };
    let label = "文本文件";
    if (head.startsWith("{") || head.startsWith("[")) label = "JSON 文本";
    else if (head.startsWith("<?xml") || head.startsWith("<plist")) label = "XML 文本";
    else if (head.startsWith("<!doctype html") || head.startsWith("<html")) label = "网页文本（HTML）";
    else if (/^https?:\/\/\S+$/.test(t.text.trim())) label = "网址文本";
    return { kind: "text", mime: "text/plain", label, encoding: t.encoding };
  }
  return { kind: "binary", mime: "application/octet-stream", label: "未知二进制文件" };
}
