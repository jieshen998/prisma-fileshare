// Office 在线编辑（docx / pptx / xlsx）
//
// 本地优先方案：不接 OnlyOffice / Google / Microsoft 在线服务——那些要么需要
// 公开链接（与私人云盘「无分享链接」冲突），要么需要一台独立重服务器
// （Prisma 免费档跑不了）。OOXML 本质是 ZIP + XML，这里在云盘自己的服务器上
// 只改文字段落 / 单元格节点，版式、图片、图表等其它部件原样保留，保存回原文件。
// 文件不经过任何第三方。
//
// 老二进制格式 doc / ppt / xls 无法安全原地修改，由调用方明确提示
// 另存为 docx / pptx / xlsx 后再编辑，不做有损转换冒充原地编辑。
//
// 编辑粒度（可用性与保真度的平衡）：
// - docx / pptx：按段落编辑。段内多个文字片段（run）合并显示，保存时写入
//   第一个片段、清空其余——段落样式、图片、表格结构不变；段内局部加粗/变色
//   这类片段级格式在改过的段落里会统一为首片段格式。
// - xlsx：共享字符串按条编辑（标注引用它的单元格），数字单元格按原值编辑，
//   公式单元格不开放（改缓存值会与公式脱节）。

import { deflateRawSync, inflateRawSync } from "node:zlib";

export type OfficeKind = "docx" | "pptx" | "xlsx";
export type OfficeSegment = {
  part: string;
  index: number;
  text: string;
  kind: "text" | "number";
  ref?: string;
};
export type OfficeGroup = { label: string; segments: OfficeSegment[] };
export type OfficeEdit = { part: string; index: number; text: string };

export const OFFICE_MAX_BYTES = 50 * 1024 * 1024; // 在线编辑上限 50MB（内存解析）
const MAX_ENTRIES = 3000;
const MAX_UNCOMPRESSED = 300 * 1024 * 1024;
const MAX_SEGMENTS = 5000;
const MAX_SEGMENT_CHARS = 20000;

export function officeKind(name: string): OfficeKind | null {
  const m = /\.(docx|pptx|xlsx)$/i.exec(name);
  return m ? (m[1]!.toLowerCase() as OfficeKind) : null;
}
export function isLegacyOffice(name: string): boolean {
  return /\.(doc|ppt|xls)$/i.test(name);
}

// ---------- ZIP 读写（保留完整路径，Office 部件路径不能拍平） ----------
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

type RawEntry = { name: string; data: Uint8Array };

function parseZipRaw(data: Uint8Array): RawEntry[] {
  if (data.length < 22) throw new Error("不是有效的 Office 文件（文件太小）");
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let eocd = -1;
  for (let i = data.length - 22; i >= Math.max(0, data.length - 22 - 65536); i--) {
    if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("不是有效的 Office 文件（找不到目录，可能已损坏或不是 docx/pptx/xlsx）");
  const count = dv.getUint16(eocd + 10, true);
  const cenOff = dv.getUint32(eocd + 16, true);
  if (count === 0xffff || cenOff === 0xffffffff) throw new Error("文件结构太复杂（ZIP64），暂不支持在线编辑，请下载后修改");
  if (count > MAX_ENTRIES) throw new Error("文件部件太多，暂不支持在线编辑，请下载后修改");
  const dec = new TextDecoder();
  const out: RawEntry[] = [];
  const seen = new Set<string>();
  let p = cenOff;
  let totalOut = 0;
  for (let i = 0; i < count; i++) {
    if (p + 46 > data.length || dv.getUint32(p, true) !== 0x02014b50) throw new Error("Office 文件目录损坏");
    const flags = dv.getUint16(p + 8, true);
    const method = dv.getUint16(p + 10, true);
    const crc = dv.getUint32(p + 16, true);
    const compSize = dv.getUint32(p + 20, true);
    const rawSize = dv.getUint32(p + 24, true);
    const nameLen = dv.getUint16(p + 28, true);
    const extraLen = dv.getUint16(p + 30, true);
    const commentLen = dv.getUint16(p + 32, true);
    const localOff = dv.getUint32(p + 42, true);
    const name = dec.decode(data.subarray(p + 46, p + 46 + nameLen));
    p += 46 + nameLen + extraLen + commentLen;
    if (flags & 1) throw new Error("加密的 Office 文件暂不支持在线编辑");
    if (compSize === 0xffffffff || rawSize === 0xffffffff) throw new Error("文件结构太复杂（ZIP64），暂不支持在线编辑");
    if (!name || name.endsWith("/")) continue; // 目录项重建时不需要
    if (seen.has(name)) throw new Error("Office 文件部件重名，暂不支持在线编辑");
    seen.add(name);
    totalOut += rawSize;
    if (totalOut > MAX_UNCOMPRESSED) throw new Error("文件解压后太大，暂不支持在线编辑，请下载后修改");
    if (localOff + 30 > data.length || dv.getUint32(localOff, true) !== 0x04034b50)
      throw new Error("Office 文件内容损坏");
    const lNameLen = dv.getUint16(localOff + 26, true);
    const lExtraLen = dv.getUint16(localOff + 28, true);
    const start = localOff + 30 + lNameLen + lExtraLen;
    const comp = data.subarray(start, start + compSize);
    if (comp.length !== compSize) throw new Error("Office 文件内容损坏（截断）");
    let raw: Uint8Array;
    if (method === 0) raw = new Uint8Array(comp);
    else if (method === 8) {
      try { raw = new Uint8Array(inflateRawSync(comp, { maxOutputLength: MAX_UNCOMPRESSED })); }
      catch { throw new Error("Office 文件解压失败（数据损坏或过大）"); }
    } else throw new Error("Office 文件压缩方式不支持（method " + method + "）");
    if (raw.length !== rawSize) throw new Error("Office 文件内容损坏（大小不符）");
    if (crc32(raw) !== crc) throw new Error("Office 文件校验失败（文件损坏）");
    out.push({ name, data: raw });
  }
  if (!out.length) throw new Error("Office 文件里没有内容");
  return out;
}

function buildZipRaw(entries: RawEntry[]): Uint8Array {
  const enc = new TextEncoder();
  const chunks: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;
  const d = new Date();
  const time = (d.getHours() << 11) | (d.getMinutes() << 5) | Math.floor(d.getSeconds() / 2);
  const date = ((Math.max(1980, d.getFullYear()) - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  for (const e of entries) {
    const nameBytes = enc.encode(e.name);
    const crc = crc32(e.data);
    let method = 0;
    let payload: Uint8Array = e.data;
    if (!/\.(png|jpe?g|gif|webp|mp4|mov|mp3|m4a|zip)$/i.test(e.name) && e.data.length > 64) {
      const def = new Uint8Array(deflateRawSync(e.data, { level: 6 }));
      if (def.length < e.data.length) { method = 8; payload = def; }
    }
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true);
    local.setUint16(4, 20, true);
    local.setUint16(6, 0x0800, true);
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

// ---------- XML 小工具 ----------
function xmlUnescape(s: string): string {
  return s.replace(/&(#x[0-9a-fA-F]+|#\d+|lt|gt|quot|apos|amp);/g, (_m, body: string) => {
    if (body === "lt") return "<";
    if (body === "gt") return ">";
    if (body === "quot") return '"';
    if (body === "apos") return "'";
    if (body === "amp") return "&";
    const cp = body.startsWith("#x") ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
    return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
  });
}
function xmlEscape(s: string): string {
  // 去掉 XML 不允许的控制字符（保留 tab/换行/回车），回车用字符引用保真
  return s
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]/g, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\r/g, "&#13;");
}
function attrOf(tagAttrs: string, attr: string): string | null {
  const m = new RegExp("(?:^|\\s)" + attr.replace(":", "\\:") + '\\s*=\\s*"([^"]*)"').exec(tagAttrs);
  return m ? xmlUnescape(m[1]!) : null;
}

type TextNode = { start: number; end: number; innerStart: number; innerEnd: number; text: string };
// 找出 <tag ...>...</tag> 与自闭合 <tag/>，顺序即 index
function findTextNodes(xml: string, tag: string): TextNode[] {
  const re = new RegExp("<" + tag + "(\\s[^>]*)?(?:/>|>([\\s\\S]*?)</" + tag + ">)", "g");
  const out: TextNode[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml))) {
    const full = m[0];
    if (full.endsWith("/>")) {
      out.push({ start: m.index, end: m.index + full.length, innerStart: m.index, innerEnd: m.index, text: "" });
    } else {
      const openLen = full.indexOf(">") + 1;
      const closeLen = tag.length + 3;
      out.push({
        start: m.index,
        end: m.index + full.length,
        innerStart: m.index + openLen,
        innerEnd: m.index + full.length - closeLen,
        text: xmlUnescape(m[2] ?? ""),
      });
    }
  }
  return out;
}
// 把第 index 个文字节点换成新文字；自闭合节点展开，首尾空格加 xml:space
function setTextNode(xml: string, tag: string, index: number, text: string): string {
  const nodes = findTextNodes(xml, tag);
  const node = nodes[index];
  if (!node) throw new Error("要修改的文字位置不存在，文件可能已变化，请重新打开");
  const preserve = /^\s|\s$/.test(text) ? ' xml:space="preserve"' : "";
  const replacement = "<" + tag + preserve + ">" + xmlEscape(text) + "</" + tag + ">";
  return xml.slice(0, node.start) + replacement + xml.slice(node.end);
}

// 段落级：找 <paraTag>...</paraTag>，段内文字节点合并；
// docx 的 <w:br/>/<w:tab/>、pptx 的 <a:br/> 在显示文本里记为换行/制表
type Para = { start: number; end: number; text: string; hasText: boolean };
function findParagraphs(xml: string, paraTag: string, textTag: string): Para[] {
  const re = new RegExp("<" + paraTag + "(\\s[^>]*)?(?:/>|>[\\s\\S]*?</" + paraTag + ">)", "g");
  const out: Para[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml))) {
    const full = m[0];
    const nodes = findTextNodes(full, textTag);
    // 按出现顺序拼文字与换行/制表标记
    const tokenRe = new RegExp(
      "<" + textTag + "(\\s[^>]*)?(?:/>|>([\\s\\S]*?)</" + textTag + ">)|<[wa]:br\\s*/>|<w:tab\\s*/>",
      "g",
    );
    let text = "";
    let t: RegExpExecArray | null;
    while ((t = tokenRe.exec(full))) {
      if (t[0].startsWith("<w:br") || t[0].startsWith("<a:br")) text += "\n";
      else if (t[0].startsWith("<w:tab")) text += "\t";
      else text += xmlUnescape(t[2] ?? "");
    }
    out.push({ start: m.index, end: m.index + full.length, text, hasText: nodes.length > 0 });
  }
  return out;
}
// 改段落：新文字写进段内第一个文字节点，其余清空。
// docx 换行还原为 <w:br/>；pptx 换行转空格（a:br 位置在 run 之外，硬塞会坏结构）。
function setParagraphText(
  xml: string, paraTag: string, textTag: string, index: number, text: string, kind: OfficeKind,
): string {
  const paras = findParagraphs(xml, paraTag, textTag);
  const para = paras[index];
  if (!para || !para.hasText) throw new Error("要修改的段落不存在，文件可能已变化，请重新打开");
  let inner = xml.slice(para.start, para.end);
  const nodes = findTextNodes(inner, textTag);
  // 从后往前替换，避免偏移失效；先清后面的，再写第一个
  for (let i = nodes.length - 1; i >= 1; i--) inner = setTextNode(inner, textTag, i, "");
  if (kind === "docx" && text.includes("\n")) {
    const joined = text.split("\n").map((s) => xmlEscape(s)).join("</w:t><w:br/><w:t xml:space=\"preserve\">");
    const node = findTextNodes(inner, textTag)[0]!;
    inner = inner.slice(0, node.start) + "<w:t xml:space=\"preserve\">" + joined + "</w:t>" + inner.slice(node.end);
  } else {
    inner = setTextNode(inner, textTag, 0, kind === "pptx" ? text.replace(/\n/g, " ") : text);
  }
  return xml.slice(0, para.start) + inner + xml.slice(para.end);
}

// ---------- 各格式的部件与分组 ----------
function partMap(entries: RawEntry[]): Map<string, string> {
  const dec = new TextDecoder();
  const map = new Map<string, string>();
  for (const e of entries) {
    if (/\.(xml|rels)$/i.test(e.name)) map.set(e.name, dec.decode(e.data));
  }
  return map;
}
function relsMap(xml: string | undefined): Map<string, string> {
  const map = new Map<string, string>();
  if (!xml) return map;
  const re = /<Relationship\s([^>]*?)\/?>/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml))) {
    const id = attrOf(m[1]!, "Id");
    const target = attrOf(m[1]!, "Target");
    if (id && target) map.set(id, target);
  }
  return map;
}
function resolveTarget(baseDir: string, target: string): string {
  if (target.startsWith("/")) return target.slice(1);
  const parts = (baseDir + "/" + target).split("/");
  const out: string[] = [];
  for (const p of parts) {
    if (p === "..") out.pop();
    else if (p && p !== ".") out.push(p);
  }
  return out.join("/");
}

type PartSpec = { part: string; label: string; paraTag: string; textTag: string };
function docxParts(parts: Map<string, string>): PartSpec[] {
  const specs: PartSpec[] = [];
  if (parts.has("word/document.xml"))
    specs.push({ part: "word/document.xml", label: "正文", paraTag: "w:p", textTag: "w:t" });
  const extra: [RegExp, string][] = [
    [/^word\/header\d*\.xml$/, "页眉"],
    [/^word\/footer\d*\.xml$/, "页脚"],
    [/^word\/footnotes\.xml$/, "脚注"],
    [/^word\/endnotes\.xml$/, "尾注"],
    [/^word\/comments\.xml$/, "批注"],
  ];
  for (const name of [...parts.keys()].sort()) {
    for (const [re, label] of extra) {
      if (re.test(name)) specs.push({ part: name, label, paraTag: "w:p", textTag: "w:t" });
    }
  }
  return specs;
}
function pptxParts(parts: Map<string, string>): PartSpec[] {
  // 按 presentation.xml 的放映顺序排页，拿不到就按文件名数字排
  const rels = relsMap(parts.get("ppt/_rels/presentation.xml.rels"));
  const pres = parts.get("ppt/presentation.xml") ?? "";
  const ordered: string[] = [];
  const re = /<p:sldId\s([^>]*?)\/?>/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(pres))) {
    const rid = attrOf(m[1]!, "r:id");
    const target = rid ? rels.get(rid) : undefined;
    if (target) {
      const part = resolveTarget("ppt", target);
      if (parts.has(part) && !ordered.includes(part)) ordered.push(part);
    }
  }
  const rest = [...parts.keys()]
    .filter((n) => /^ppt\/slides\/slide\d+\.xml$/.test(n) && !ordered.includes(n))
    .sort((a, b) => Number(/\d+/.exec(a)![0]) - Number(/\d+/.exec(b)![0]));
  return [...ordered, ...rest].map((part, i) => ({
    part, label: "第 " + (i + 1) + " 页", paraTag: "a:p", textTag: "a:t",
  }));
}

type SheetSpec = { part: string; label: string };
function xlsxSheets(parts: Map<string, string>): SheetSpec[] {
  const rels = relsMap(parts.get("xl/_rels/workbook.xml.rels"));
  const wb = parts.get("xl/workbook.xml") ?? "";
  const sheets: SheetSpec[] = [];
  const re = /<sheet\s([^>]*?)\/?>/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(wb))) {
    const name = attrOf(m[1]!, "name") ?? "工作表";
    const rid = attrOf(m[1]!, "r:id");
    const target = rid ? rels.get(rid) : undefined;
    if (target) {
      const part = resolveTarget("xl", target);
      if (parts.has(part)) sheets.push({ part, label: name });
    }
  }
  if (!sheets.length) {
    for (const name of [...parts.keys()].sort()) {
      if (/^xl\/worksheets\/sheet\d+\.xml$/.test(name))
        sheets.push({ part: name, label: name.split("/").pop()!.replace(/\.xml$/, "") });
    }
  }
  return sheets;
}

// xlsx 单元格扫描：index = 该部件内 <c> 的顺序号（保存时按同一顺序定位）
type Cell = { index: number; ref: string; type: string; formula: boolean; value: string | null; inlineText: string | null };
function scanCells(xml: string): Cell[] {
  const re = /<c(\s[^>]*)?(?:\/>|>([\s\S]*?)<\/c>)/g;
  const out: Cell[] = [];
  let m: RegExpExecArray | null;
  let i = 0;
  while ((m = re.exec(xml))) {
    const attrs = m[1] ?? "";
    const inner = m[2] ?? "";
    const v = /<v>([^<]*)<\/v>/.exec(inner);
    const inline = inner.includes("<is>") || inner.includes("<is ")
      ? findTextNodes(inner, "t").map((n) => n.text).join("")
      : null;
    out.push({
      index: i++,
      ref: attrOf(attrs, "r") ?? "",
      type: attrOf(attrs, "t") ?? "n",
      formula: /<f[\s>]/.test(inner),
      value: v ? xmlUnescape(v[1]!) : null,
      inlineText: inline,
    });
  }
  return out;
}
function setCellValue(xml: string, index: number, text: string, isNumber: boolean): string {
  const re = /<c(\s[^>]*)?(?:\/>|>([\s\S]*?)<\/c>)/g;
  let m: RegExpExecArray | null;
  let i = 0;
  while ((m = re.exec(xml))) {
    if (i++ !== index) continue;
    const full = m[0];
    const attrs = m[1] ?? "";
    const inner = m[2] ?? "";
    let newInner: string;
    if (isNumber) {
      if (!/<v>[^<]*<\/v>/.test(inner)) throw new Error("要修改的单元格不存在，文件可能已变化，请重新打开");
      newInner = inner.replace(/<v>[^<]*<\/v>/, "<v>" + xmlEscape(text) + "</v>");
    } else {
      // 内联字符串：写进第一个 <t>，其余清空（从后往前）
      let is = inner;
      const nodes = findTextNodes(is, "t");
      if (!nodes.length) throw new Error("要修改的单元格不存在，文件可能已变化，请重新打开");
      for (let k = nodes.length - 1; k >= 1; k--) is = setTextNode(is, "t", k, "");
      newInner = setTextNode(is, "t", 0, text);
    }
    return xml.slice(0, m.index) + "<c" + attrs + ">" + newInner + "</c>" + xml.slice(m.index + full.length);
  }
  throw new Error("要修改的单元格不存在，文件可能已变化，请重新打开");
}

// ---------- 对外：提取可编辑内容 / 应用修改 ----------
export function extractOffice(kind: OfficeKind, data: Uint8Array): OfficeGroup[] {
  const entries = parseZipRaw(data);
  const parts = partMap(entries);
  const groups: OfficeGroup[] = [];
  let total = 0;
  const push = (g: OfficeGroup) => {
    if (!g.segments.length) return;
    total += g.segments.length;
    if (total > MAX_SEGMENTS) throw new Error("文件内容太多（超过 " + MAX_SEGMENTS + " 段），暂不支持在线编辑，请下载后修改");
    groups.push(g);
  };

  if (kind === "docx" || kind === "pptx") {
    const specs = kind === "docx" ? docxParts(parts) : pptxParts(parts);
    if (!specs.length) throw new Error("这个文件里没找到可编辑的文字部件，可能不是标准的 " + kind + " 文件");
    for (const spec of specs) {
      const xml = parts.get(spec.part)!;
      const paras = findParagraphs(xml, spec.paraTag, spec.textTag);
      push({
        label: spec.label,
        segments: paras
          .map((p, i) => ({ part: spec.part, index: i, text: p.text, kind: "text" as const, has: p.hasText }))
          .filter((s) => s.has)
          .map(({ has: _has, ...s }) => s),
      });
    }
  } else {
    const sheets = xlsxSheets(parts);
    if (!sheets.length) throw new Error("这个文件里没找到工作表，可能不是标准的 xlsx 文件");
    // 共享字符串：先扫各表引用关系，给每条标注单元格位置
    const sharedXml = parts.get("xl/sharedStrings.xml");
    const refsByShared = new Map<number, string[]>();
    const sheetCells = sheets.map((s) => ({ spec: s, cells: scanCells(parts.get(s.part)!) }));
    for (const { spec, cells } of sheetCells) {
      for (const c of cells) {
        if (c.type === "s" && c.value !== null && /^\d+$/.test(c.value)) {
          const idx = Number(c.value);
          const list = refsByShared.get(idx) ?? [];
          list.push(spec.label + "!" + c.ref);
          refsByShared.set(idx, list);
        }
      }
    }
    if (sharedXml) {
      const sis = findParagraphs(sharedXml, "si", "t");
      push({
        label: "单元格文字",
        segments: sis
          .map((p, i) => {
            const refs = refsByShared.get(i) ?? [];
            const ref = refs.length
              ? refs.slice(0, 3).join("、") + (refs.length > 3 ? " 等 " + refs.length + " 处（改一处全改）" : refs.length > 1 ? "（改一处全改）" : "")
              : undefined;
            return { part: "xl/sharedStrings.xml", index: i, text: p.text, kind: "text" as const, ref, has: p.hasText };
          })
          .filter((s) => s.has)
          .map(({ has: _has, ...s }) => s),
      });
    }
    for (const { spec, cells } of sheetCells) {
      const segments: OfficeSegment[] = [];
      for (const c of cells) {
        if (c.formula) continue; // 公式单元格不开放
        if (c.type === "inlineStr" && c.inlineText !== null) {
          segments.push({ part: spec.part, index: c.index, text: c.inlineText, kind: "text", ref: spec.label + "!" + c.ref });
        } else if ((c.type === "n" || c.type === "") && c.value !== null && c.value !== "") {
          segments.push({ part: spec.part, index: c.index, text: c.value, kind: "number", ref: spec.label + "!" + c.ref });
        }
      }
      push({ label: spec.label + "（数字/内联文字）", segments });
    }
  }
  if (!groups.length) throw new Error("这个文件里没有可编辑的文字或数字");
  return groups;
}

export function applyOfficeEdits(kind: OfficeKind, data: Uint8Array, edits: OfficeEdit[]): Uint8Array {
  if (!edits.length) throw new Error("没有要保存的修改");
  if (edits.length > MAX_SEGMENTS) throw new Error("一次修改太多段，请分批保存");
  // 先用提取结果校验每个 edit 的位置与类型真实存在，防止改错部件
  const groups = extractOffice(kind, data);
  const valid = new Map<string, OfficeSegment>();
  for (const g of groups) for (const s of g.segments) valid.set(s.part + "#" + s.index, s);
  for (const e of edits) {
    if (typeof e.text !== "string" || e.text.length > MAX_SEGMENT_CHARS)
      throw new Error("有一段文字太长（超过 " + MAX_SEGMENT_CHARS + " 字），未保存");
    const seg = valid.get(e.part + "#" + e.index);
    if (!seg) throw new Error("要修改的位置不存在，文件可能已变化，请重新打开");
    if (seg.kind === "number") {
      const t = e.text.trim();
      if (!t || !Number.isFinite(Number(t))) throw new Error("「" + (seg.ref ?? "") + "」是数字单元格，只能填数字，未保存");
      e.text = String(Number(t));
    }
  }
  const entries = parseZipRaw(data);
  const parts = partMap(entries);
  const byPart = new Map<string, OfficeEdit[]>();
  for (const e of edits) {
    const list = byPart.get(e.part) ?? [];
    list.push(e);
    byPart.set(e.part, list);
  }
  const enc = new TextEncoder();
  const newEntries = entries.map((entry) => {
    const list = byPart.get(entry.name);
    if (!list) return entry;
    let xml = parts.get(entry.name);
    if (xml === undefined) throw new Error("要修改的部件不存在，请重新打开");
    // 同一部件内从大到小改，段落/单元格顺序号不受前面修改影响
    for (const e of [...list].sort((a, b) => b.index - a.index)) {
      const seg = valid.get(e.part + "#" + e.index)!;
      if (kind === "xlsx" && e.part !== "xl/sharedStrings.xml") {
        xml = setCellValue(xml, e.index, e.text, seg.kind === "number");
      } else if (kind === "xlsx") {
        xml = setParagraphText(xml, "si", "t", e.index, e.text, kind);
      } else if (kind === "docx") {
        xml = setParagraphText(xml, "w:p", "w:t", e.index, e.text, kind);
      } else {
        xml = setParagraphText(xml, "a:p", "a:t", e.index, e.text, kind);
      }
    }
    return { name: entry.name, data: enc.encode(xml) };
  });
  const rebuilt = buildZipRaw(newEntries);
  // 保存前自检：重建文件必须能重新解析，且改过的位置确实是新文字
  const check = extractOffice(kind, rebuilt);
  const checkMap = new Map<string, string>();
  for (const g of check) for (const s of g.segments) checkMap.set(s.part + "#" + s.index, s.text);
  for (const e of edits) {
    const expected = kind === "pptx" ? e.text.replace(/\n/g, " ") : e.text;
    if (checkMap.get(e.part + "#" + e.index) !== expected)
      throw new Error("保存前自检没通过，未保存，原文件没动");
  }
  return rebuilt;
}
