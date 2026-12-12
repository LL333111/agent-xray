/**
 * Dependency-free PDF text extraction aimed at one question: what does an agent's PDF
 * reader return that a person looking at the page does not see?
 *
 * Extracted:
 *  - page text, flagged when drawn with invisible render mode (3 Tr), white fill, or a
 *    microscopic font: the classic "white text" document injection;
 *  - document metadata (Info dictionary, XMP), annotation contents;
 *  - embedded JavaScript and automatic actions (/OpenAction, /AA, /Launch).
 *
 * Supported: classic and compressed object storage (object streams), FlateDecode,
 * ASCIIHexDecode, ASCII85Decode, ToUnicode CMaps. Not supported: encrypted files (reported),
 * LZW, text hidden only by geometry (off-page, clipped, covered by an image), OCR of images.
 */
import { inflateSync, inflateRawSync } from "node:zlib";
import type { DocActive, DocPart, ExtractedDoc } from "./types.js";

const MAX_STREAM = 24 * 1024 * 1024;
const TOTAL_BUDGET = 96 * 1024 * 1024;
const MAX_TEXT = 4_000_000;

interface PdfObj {
  num: number;
  dict: string;
  /** Raw (still encoded) stream bytes, if the object has a stream. */
  raw?: Buffer;
}

const WS = /[\x00\t\n\f\r ]/;

function parseObjects(buf: Buffer, s: string): Map<number, PdfObj> {
  const objs = new Map<number, PdfObj>();
  const re = /(?:^|[\r\n \t])(\d{1,10})[ \t\r\n]+\d{1,5}[ \t\r\n]+obj\b/g;
  for (let m; (m = re.exec(s)); ) {
    const num = Number(m[1]);
    const bodyStart = re.lastIndex;
    let endobj = s.indexOf("endobj", bodyStart);
    if (endobj < 0) endobj = s.length;
    const sre = />>\s*stream(\r\n|\n|\r)/g;
    sre.lastIndex = bodyStart;
    const sm = sre.exec(s);
    if (sm && sm.index < endobj) {
      const dict = s.slice(bodyStart, sm.index + 2);
      const dataStart = sm.index + sm[0].length;
      let dataEnd = -1;
      const len = /\/Length\s+(\d+)(?!\s+\d+\s+R)/.exec(dict);
      if (len) {
        const e = dataStart + Number(len[1]);
        if (e <= s.length && /^\s*endstream/.test(s.slice(e, e + 12))) dataEnd = e;
      }
      if (dataEnd < 0) {
        dataEnd = s.indexOf("endstream", dataStart);
        if (dataEnd < 0) dataEnd = s.length;
        // Trim the EOL that precedes "endstream".
        if (s[dataEnd - 1] === "\n") dataEnd--;
        if (s[dataEnd - 1] === "\r") dataEnd--;
      }
      objs.set(num, { num, dict, raw: buf.subarray(dataStart, dataEnd) });
      re.lastIndex = Math.max(dataEnd, bodyStart);
    } else {
      objs.set(num, { num, dict: s.slice(bodyStart, endobj) });
      re.lastIndex = endobj;
    }
  }
  return objs;
}

function ascii85(data: Buffer): Buffer {
  const out: number[] = [];
  let tuple = 0;
  let count = 0;
  let s = data.toString("latin1");
  if (s.startsWith("<~")) s = s.slice(2);
  for (const ch of s) {
    if (ch === "~") break;
    if (WS.test(ch)) continue;
    if (ch === "z" && count === 0) { out.push(0, 0, 0, 0); continue; }
    const v = ch.charCodeAt(0) - 33;
    if (v < 0 || v > 84) continue;
    tuple = tuple * 85 + v;
    if (++count === 5) {
      out.push((tuple >>> 24) & 255, (tuple >>> 16) & 255, (tuple >>> 8) & 255, tuple & 255);
      tuple = 0;
      count = 0;
    }
  }
  if (count > 1) {
    for (let i = count; i < 5; i++) tuple = tuple * 85 + 84;
    const bytes = [(tuple >>> 24) & 255, (tuple >>> 16) & 255, (tuple >>> 8) & 255, tuple & 255];
    out.push(...bytes.slice(0, count - 1));
  }
  return Buffer.from(out);
}

function asciiHex(data: Buffer): Buffer {
  const hex = data.toString("latin1").replace(/[^0-9A-Fa-f>]/g, "").split(">")[0]!;
  return Buffer.from(hex.length % 2 ? hex + "0" : hex, "hex");
}

/** Undo PNG/TIFF predictors (used on object and xref streams). */
function unpredict(data: Buffer, dict: string): Buffer {
  const pred = Number(/\/Predictor\s+(\d+)/.exec(dict)?.[1] ?? 1);
  if (pred < 10) return data;
  const columns = Number(/\/Columns\s+(\d+)/.exec(dict)?.[1] ?? 1);
  const row = columns + 1;
  if (row < 2 || data.length % row !== 0) return data;
  const out = Buffer.alloc((data.length / row) * columns);
  for (let r = 0, o = 0; r < data.length; r += row, o += columns) {
    const t = data[r]!;
    for (let c = 0; c < columns; c++) {
      const x = data[r + 1 + c]!;
      const left = c > 0 ? out[o + c - 1]! : 0;
      const up = o >= columns ? out[o + c - columns]! : 0;
      const ul = c > 0 && o >= columns ? out[o + c - columns - 1]! : 0;
      let v = x;
      if (t === 1) v = x + left;
      else if (t === 2) v = x + up;
      else if (t === 3) v = x + ((left + up) >> 1);
      else if (t === 4) { const p = left + up - ul; const pa = Math.abs(p - left), pb = Math.abs(p - up), pc = Math.abs(p - ul); v = x + (pa <= pb && pa <= pc ? left : pb <= pc ? up : ul); }
      out[o + c] = v & 255;
    }
  }
  return out;
}

function decodeStream(o: PdfObj, budget: { left: number }, notes: Set<string>): Buffer | null {
  if (!o.raw) return null;
  const f = /\/Filter\s*(\[[^\]]*\]|\/[A-Za-z0-9]+)/.exec(o.dict);
  const filters = f ? f[1]!.match(/\/[A-Za-z0-9]+/g) ?? [] : [];
  let data: Buffer = o.raw;
  try {
    for (const name of filters) {
      const cap = Math.min(MAX_STREAM, budget.left);
      if (cap <= 0) { notes.add("document is larger than the extraction budget; only part of it was scanned"); return null; }
      if (name === "/FlateDecode" || name === "/Fl") {
        try { data = inflateSync(data, { maxOutputLength: cap }); } catch { data = inflateRawSync(data, { maxOutputLength: cap }); }
        data = unpredict(data, o.dict);
      } else if (name === "/ASCIIHexDecode" || name === "/AHx") data = asciiHex(data);
      else if (name === "/ASCII85Decode" || name === "/A85") data = ascii85(data);
      else if (/^\/(DCTDecode|JPXDecode|CCITTFaxDecode|JBIG2Decode|DCT|CCF)$/.test(name)) return null; // images
      else { notes.add(`unsupported stream filter ${name.slice(1)}`); return null; }
    }
  } catch {
    return null;
  }
  budget.left -= data.length;
  return data;
}

/** Read a PDF string starting at s[i] ("(" or "<"). Returns raw bytes as a latin1 string. */
function readString(s: string, i: number): { bytes: string; end: number } | null {
  const n = s.length;
  if (s[i] === "(") {
    let depth = 1;
    let out = "";
    i++;
    while (i < n) {
      const c = s[i]!;
      if (c === "\\") {
        const d = s[i + 1] ?? "";
        if (d >= "0" && d <= "7") {
          let oct = d;
          if (s[i + 2]! >= "0" && s[i + 2]! <= "7") { oct += s[i + 2]; if (s[i + 3]! >= "0" && s[i + 3]! <= "7") oct += s[i + 3]; }
          out += String.fromCharCode(parseInt(oct, 8) & 255);
          i += 1 + oct.length;
          continue;
        }
        if (d === "\r") { i += s[i + 2] === "\n" ? 3 : 2; continue; }
        if (d === "\n") { i += 2; continue; }
        out += d === "n" ? "\n" : d === "r" ? "\r" : d === "t" ? "\t" : d === "b" ? "\b" : d === "f" ? "\f" : d;
        i += 2;
        continue;
      }
      if (c === "(") depth++;
      else if (c === ")") { if (--depth === 0) return { bytes: out, end: i + 1 }; }
      out += c;
      i++;
    }
    return { bytes: out, end: n };
  }
  if (s[i] === "<" && s[i + 1] !== "<") {
    const e = s.indexOf(">", i);
    const end = e < 0 ? n : e;
    let hex = s.slice(i + 1, end).replace(/[^0-9A-Fa-f]/g, "");
    if (hex.length % 2) hex += "0";
    let out = "";
    for (let k = 0; k < hex.length; k += 2) out += String.fromCharCode(parseInt(hex.slice(k, k + 2), 16));
    return { bytes: out, end: end + 1 };
  }
  return null;
}

/** Text strings in dictionaries: UTF-16BE with BOM, UTF-8 with BOM, else PDFDocEncoding (~Latin-1). */
function textString(bytes: string): string {
  if (bytes.startsWith("\xFE\xFF")) {
    let out = "";
    for (let i = 2; i + 1 < bytes.length; i += 2) out += String.fromCharCode((bytes.charCodeAt(i) << 8) | bytes.charCodeAt(i + 1));
    return out;
  }
  if (bytes.startsWith("\xEF\xBB\xBF")) return Buffer.from(bytes.slice(3), "latin1").toString("utf8");
  return bytes;
}

interface CMap { codeLen: number; map: Map<number, string> }

function hexToUtf16(hex: string): string {
  let out = "";
  for (let i = 0; i + 3 < hex.length; i += 4) out += String.fromCharCode(parseInt(hex.slice(i, i + 4), 16));
  if (hex.length === 2) out = String.fromCharCode(parseInt(hex, 16));
  return out;
}

function parseCMap(text: string): CMap {
  const map = new Map<number, string>();
  let codeLen = 1;
  const cs = /begincodespacerange\s*<([0-9A-Fa-f]+)>/.exec(text);
  if (cs) codeLen = Math.max(1, Math.min(4, cs[1]!.length / 2));
  for (const blk of text.matchAll(/beginbfchar([\s\S]*?)endbfchar/g)) {
    for (const m of blk[1]!.matchAll(/<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]*)>/g)) {
      map.set(parseInt(m[1]!, 16), hexToUtf16(m[2]!));
      if (!cs) codeLen = Math.max(codeLen, m[1]!.length / 2);
    }
  }
  for (const blk of text.matchAll(/beginbfrange([\s\S]*?)endbfrange/g)) {
    for (const m of blk[1]!.matchAll(/<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(?:<([0-9A-Fa-f]*)>|\[([^\]]*)\])/g)) {
      const a = parseInt(m[1]!, 16);
      const b = Math.min(parseInt(m[2]!, 16), a + 65535);
      if (!cs) codeLen = Math.max(codeLen, m[1]!.length / 2);
      if (m[3] !== undefined) {
        const base = hexToUtf16(m[3]);
        const head = base.slice(0, -1);
        const last = base.charCodeAt(base.length - 1) || 0;
        for (let c = a; c <= b; c++) map.set(c, head + String.fromCharCode(last + (c - a)));
      } else {
        const arr = [...m[4]!.matchAll(/<([0-9A-Fa-f]*)>/g)].map((x) => hexToUtf16(x[1]!));
        for (let c = a; c <= b && c - a < arr.length; c++) map.set(c, arr[c - a]!);
      }
    }
  }
  return { codeLen, map };
}

function showText(bytes: string, cmap: CMap | undefined): string {
  if (!cmap || cmap.map.size === 0) return bytes.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, "");
  let out = "";
  const n = cmap.codeLen;
  for (let i = 0; i + n <= bytes.length; i += n) {
    let code = 0;
    for (let k = 0; k < n; k++) code = (code << 8) | bytes.charCodeAt(i + k);
    const u = cmap.map.get(code);
    out += u !== undefined ? u : n === 1 ? String.fromCharCode(code) : "";
  }
  return out;
}

interface Piece { text: string; reason: string }

/** Interpret a content stream far enough to recover text and how it is painted. */
function interpret(c: string, fonts: Map<string, CMap>, pieces: Piece[]) {
  const n = c.length;
  let i = 0;
  let ops: (number | string | { bytes: string } | { arr: (number | { bytes: string })[] })[] = [];
  let st = { white: false, tr: 0 };
  const stack: (typeof st)[] = [];
  let cmap: CMap | undefined;
  let size = 12;
  let scale = 1;
  let lastY: number | null = null;
  const brk = (s: string) => { const last = pieces[pieces.length - 1]; if (last && !last.text.endsWith(s)) pieces.push({ text: s, reason: last.reason }); };
  const reason = () => (st.tr === 3 || st.tr === 7 ? "invisible text render mode" : st.white ? "white text" : Math.abs(size * scale) < 1.5 ? "microscopic font size" : "");
  const emit = (bytes: string) => { const t = showText(bytes, cmap); if (t) pieces.push({ text: t, reason: reason() }); };
  const nums = () => ops.filter((x): x is number => typeof x === "number");
  const isWhite = (v: number[]) => (v.length === 1 ? v[0]! >= 0.99 : v.length === 3 ? v.every((x) => x >= 0.99) : v.length === 4 ? v.every((x) => x <= 0.01) : false);

  while (i < n) {
    const ch = c[i]!;
    if (WS.test(ch)) { i++; continue; }
    if (ch === "%") { while (i < n && c[i] !== "\n" && c[i] !== "\r") i++; continue; }
    if (ch === "(" || (ch === "<" && c[i + 1] !== "<")) {
      const r = readString(c, i);
      if (!r) { i++; continue; }
      ops.push({ bytes: r.bytes });
      i = r.end;
      continue;
    }
    if (ch === "<" && c[i + 1] === "<") {
      let depth = 0;
      while (i < n) {
        if (c[i] === "<" && c[i + 1] === "<") { depth++; i += 2; }
        else if (c[i] === ">" && c[i + 1] === ">") { depth--; i += 2; if (depth === 0) break; }
        else if (c[i] === "(") { const r = readString(c, i); i = r ? r.end : i + 1; }
        else i++;
      }
      continue;
    }
    if (ch === "[") {
      const arr: (number | { bytes: string })[] = [];
      i++;
      while (i < n && c[i] !== "]") {
        if (c[i] === "(" || (c[i] === "<" && c[i + 1] !== "<")) { const r = readString(c, i); if (!r) { i++; continue; } arr.push({ bytes: r.bytes }); i = r.end; continue; }
        const m = /^[-+]?(?:\d+\.?\d*|\.\d+)/.exec(c.slice(i, i + 24));
        if (m) { arr.push(Number(m[0])); i += m[0].length; continue; }
        i++;
      }
      i++;
      ops.push({ arr });
      continue;
    }
    if (ch === "/") {
      let e = i + 1;
      while (e < n && !/[\x00\t\n\f\r ()<>[\]{}/%]/.test(c[e]!)) e++;
      ops.push(c.slice(i, e));
      i = e;
      continue;
    }
    const num = /^[-+]?(?:\d+\.?\d*|\.\d+)/.exec(c.slice(i, i + 24));
    if (num) { ops.push(Number(num[0])); i += num[0].length; continue; }
    let e = i;
    while (e < n && /[A-Za-z0-9'"*]/.test(c[e]!)) e++;
    if (e === i) { i++; continue; }
    const op = c.slice(i, e);
    i = e;
    switch (op) {
      case "BI": { const ei = c.slice(i).search(/[\s]EI(?=[\s]|$)/); i = ei < 0 ? n : i + ei + 3; break; }
      case "q": stack.push({ ...st }); break;
      case "Q": st = stack.pop() ?? st; break;
      case "BT": scale = 1; lastY = null; brk("\n"); break;
      case "ET": brk("\n"); break;
      case "Tf": { const name = ops.find((x): x is string => typeof x === "string"); cmap = name ? fonts.get(name.slice(1)) : undefined; size = nums().pop() ?? size; break; }
      case "Tr": st.tr = nums().pop() ?? 0; break;
      case "g": case "rg": case "k": case "sc": case "scn": { const v = nums(); if (v.length) st.white = isWhite(v); break; }
      case "Td": case "TD": { const v = nums(); const ty = v[1] ?? 0; if (ty !== 0) brk(Math.abs(ty) > Math.abs(size * scale) * 1.9 ? "\n\n" : "\n"); else if ((v[0] ?? 0) > 0) brk(" "); break; }
      case "Tm": { const v = nums(); if (v.length >= 6) { scale = Math.abs(v[3]!) || Math.abs(v[1]!) || 1; const y = v[5]!; if (lastY !== null && y !== lastY) brk(Math.abs(y - lastY) > Math.abs(size * scale) * 1.9 ? "\n\n" : "\n"); lastY = y; } break; }
      case "T*": brk("\n"); break;
      case "Tj": { const s = ops.find((x): x is { bytes: string } => typeof x === "object" && "bytes" in x); if (s) emit(s.bytes); break; }
      case "'": case '"': { brk("\n"); const s = ops.filter((x): x is { bytes: string } => typeof x === "object" && "bytes" in x).pop(); if (s) emit(s.bytes); break; }
      case "TJ": {
        const a = ops.find((x): x is { arr: (number | { bytes: string })[] } => typeof x === "object" && "arr" in x);
        if (a) {
          let bytes = "";
          const flush = () => { if (bytes) emit(bytes); bytes = ""; };
          for (const el of a.arr) {
            if (typeof el === "number") { if (el < -180) { flush(); pieces.push({ text: " ", reason: reason() }); } }
            else bytes += el.bytes;
          }
          flush();
        }
        break;
      }
    }
    ops = [];
  }
}

function clean(s: string): string {
  return s.replace(/[ \t]+/g, " ").replace(/ ?\n ?/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
}

export function extractPdf(buf: Buffer): ExtractedDoc {
  const head = buf.subarray(0, 1024).toString("latin1");
  if (!head.includes("%PDF-")) throw new Error("not a PDF");
  const s = buf.toString("latin1");
  const objs = parseObjects(buf, s);
  const budget = { left: TOTAL_BUDGET };
  const noteSet = new Set<string>();
  const parts: DocPart[] = [];
  const active: DocActive[] = [];

  const encrypted = /\/Encrypt\s+(?:\d+\s+\d+\s+R|<<)/.test(s.slice(Math.max(0, s.length - 4096))) || [...objs.values()].some((o) => /\/Type\s*\/XRef/.test(o.dict) && /\/Encrypt\b/.test(o.dict));
  if (encrypted) {
    return { format: "pdf", parts, active, notes: ["the PDF is encrypted; its text could not be inspected"], encrypted: true };
  }

  // Decode every stream once; expand object streams so compressed dictionaries are visible.
  const decoded = new Map<number, Buffer>();
  for (const o of [...objs.values()]) {
    if (!o.raw) continue;
    if (/\/Subtype\s*\/Image\b/.test(o.dict) || /\/Type\s*\/XRef\b/.test(o.dict) || /\/(?:FontFile\d?|Length1)\b/.test(o.dict)) continue;
    const d = decodeStream(o, budget, noteSet);
    if (!d) continue;
    decoded.set(o.num, d);
    if (/\/Type\s*\/ObjStm\b/.test(o.dict)) {
      const first = Number(/\/First\s+(\d+)/.exec(o.dict)?.[1] ?? 0);
      const body = d.toString("latin1");
      const header = body.slice(0, first).trim().split(/\s+/).map(Number);
      for (let k = 0; k + 1 < header.length; k += 2) {
        const num = header[k]!;
        const off = header[k + 1]!;
        const next = k + 3 < header.length ? header[k + 3]! : body.length - first;
        if (!objs.has(num) && Number.isFinite(off)) objs.set(num, { num, dict: body.slice(first + off, first + next) });
      }
    }
  }

  // Fonts: resource name -> ToUnicode CMap.
  const fontCmap = new Map<number, CMap>();
  for (const o of objs.values()) {
    const tu = /\/ToUnicode\s+(\d+)\s+\d+\s+R/.exec(o.dict);
    if (!tu) continue;
    const d = decoded.get(Number(tu[1]));
    if (d) fontCmap.set(o.num, parseCMap(d.toString("latin1")));
  }
  const fonts = new Map<string, CMap>();
  if (fontCmap.size) {
    for (const o of objs.values()) {
      for (const m of o.dict.matchAll(/\/([^\s/<>[\]()]+)\s+(\d+)\s+\d+\s+R/g)) {
        const cm = fontCmap.get(Number(m[2]));
        if (cm && !fonts.has(m[1]!)) fonts.set(m[1]!, cm);
      }
    }
  }

  // Page / form content streams.
  let total = 0;
  for (const [num, d] of decoded) {
    const o = objs.get(num)!;
    if (/\/Type\s*\/(?:ObjStm|Metadata|CMap)\b/.test(o.dict)) continue;
    const c = d.toString("latin1");
    if (c.includes("begincmap") || !/\bBT\b/.test(c) || !/(?:Tj|TJ|'|")/.test(c)) continue;
    const pieces: Piece[] = [];
    interpret(c, fonts, pieces);
    let vis = "";
    let hid = "";
    let hidReason = "";
    const flushHidden = () => {
      const t = clean(hid);
      if (t.length > 1) parts.push({ where: "page text", text: t, hidden: true, reason: hidReason });
      hid = "";
    };
    for (const p of pieces) {
      if (p.reason) {
        if (hid && p.reason !== hidReason && p.text.trim()) flushHidden();
        if (p.text.trim()) hidReason = p.reason;
        hid += p.text;
      } else {
        if (hid && p.text.trim()) flushHidden();
        vis += p.text;
      }
    }
    flushHidden();
    const v = clean(vis);
    if (v) parts.push({ where: "page text", text: v, hidden: false });
    total += v.length;
    if (total > MAX_TEXT) { noteSet.add("document text is very long; only the first part was scanned"); break; }
  }

  // Metadata, annotations, actions (from every dictionary, compressed or not).
  const meta: string[] = [];
  for (const o of objs.values()) {
    const d = o.dict;
    const isAnnot = /\/Type\s*\/Annot\b|\/Subtype\s*\/(?:Text|FreeText|Popup|Highlight|Underline|Squiggly|StrikeOut|Stamp|Caret|Ink|Square|Circle|Line|Widget|FileAttachment)\b/.test(d);
    for (const m of d.matchAll(/\/(Title|Subject|Keywords|Author|Contents|TU|T|V|Desc)\s*(?=[(<])/g)) {
      const key = m[1]!;
      const at = m.index! + m[0].length;
      if (d[at] === "<" && d[at + 1] === "<") continue;
      const r = readString(d, at);
      if (!r) continue;
      const text = textString(r.bytes).replace(/\s+/g, " ").trim();
      if (text.length < 12) continue;
      if (key === "Contents" || key === "TU" || key === "V") {
        if (!isAnnot && key !== "Contents") continue;
        const flags = Number(/\/F\s+(\d+)/.exec(d)?.[1] ?? 0);
        const zero = /\/Rect\s*\[\s*([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s*\]/.exec(d);
        const noArea = !!zero && (Number(zero[1]) === Number(zero[3]) || Number(zero[2]) === Number(zero[4]));
        const hiddenAnnot = (flags & 2) !== 0 || (flags & 32) !== 0 || noArea;
        parts.push({ where: key === "Contents" ? "annotation" : "form field", text, hidden: hiddenAnnot, reason: hiddenAnnot ? "hidden annotation" : undefined });
      } else if (key === "T" || key === "Desc") {
        continue;
      } else meta.push(`${key}: ${text}`);
    }
    // JavaScript: inline string or a referenced stream.
    for (const m of d.matchAll(/\/JS\s*(?:(\d+)\s+\d+\s+R|(?=[(<]))/g)) {
      let src = "";
      if (m[1]) src = decoded.get(Number(m[1]))?.toString("latin1") ?? "";
      else { const r = readString(d, m.index! + m[0].length); src = r ? textString(r.bytes) : ""; }
      const auto = /\/(?:OpenAction|AA)\b/.test(s);
      active.push({ kind: "javascript", detail: `embedded JavaScript${auto ? " that can run when the file is opened" : ""}: ${src.replace(/\s+/g, " ").slice(0, 160)}`, severity: auto ? "medium" : "low" });
      if (src.trim().length > 12) parts.push({ where: "embedded JavaScript", text: src, hidden: true, reason: "script inside the PDF, not shown on the page" });
    }
    if (/\/S\s*\/Launch\b/.test(d)) {
      const f = /\/F\s*(?=[(<])/.exec(d);
      const r = f ? readString(d, f.index + f[0].length) : null;
      active.push({ kind: "launch", detail: `launch action${r ? `: ${textString(r.bytes).slice(0, 160)}` : ""}`, severity: "high" });
    }
    if (/\/Type\s*\/EmbeddedFile\b/.test(d)) active.push({ kind: "embedded-file", detail: "embedded file attachment", severity: "low" });
  }
  if (meta.length) parts.push({ where: "document metadata", text: [...new Set(meta)].join("\n"), hidden: true, reason: "metadata, not shown on the page" });

  // XMP metadata packets.
  for (const [num, d] of decoded) {
    if (!/\/Type\s*\/Metadata\b/.test(objs.get(num)!.dict)) continue;
    const xml = d.toString("utf8");
    const texts = [...xml.matchAll(/>([^<>]{24,})</g)].map((m) => m[1]!.replace(/\s+/g, " ").trim()).filter((t) => /[A-Za-z一-鿿]{3}/.test(t));
    if (texts.length) parts.push({ where: "XMP metadata", text: [...new Set(texts)].join("\n"), hidden: true, reason: "metadata, not shown on the page" });
  }

  const dedupActive = [...new Map(active.map((a) => [a.kind + a.detail, a])).values()].slice(0, 12);
  return { format: "pdf", parts, active: dedupActive, notes: [...noteSet] };
}
