/**
 * Text extraction from OOXML (.docx/.pptx/.xlsx and macro/template variants) and
 * OpenDocument files, including the places a reader does not see: hidden runs (w:vanish),
 * white or microscopic text, deleted tracked changes, field codes, comments, speaker notes,
 * hidden slides and document properties.
 *
 * Grounding: ".docx indirection" in skill folders (Trail of Bits, 2026-06); hidden-text
 * resume/document injections against LLM pipelines.
 */
import { listZip, readZipEntry, type ZipEntry } from "./zip.js";
import { decodeXmlEntities, type DocActive, type DocPart, type ExtractedDoc } from "./types.js";

const TOTAL_BUDGET = 64 * 1024 * 1024;

const stripXml = (s: string) => decodeXmlEntities(s.replace(/<[^>]+>/g, " ")).replace(/[ \t]+/g, " ").trim();

function isOn(rPr: string, tag: string): boolean {
  const m = new RegExp(`<w:${tag}\\b([^>]*)\\/?>`).exec(rPr);
  return !!m && !/w:val="(?:0|false|off)"/i.test(m[1]!);
}

/** Why a Word run is not visible to a reader, or "" if it is. */
function runHiddenReason(rPr: string, hiddenStyles: Set<string>): string {
  if (isOn(rPr, "vanish") || isOn(rPr, "webHidden")) return "hidden text (w:vanish)";
  const color = /<w:color\b[^>]*w:val="([0-9A-Fa-f]{6})"/.exec(rPr)?.[1]?.toUpperCase();
  if (color && /^F[C-F]F[C-F]F[C-F]$/.test(color)) return "white text";
  const sz = /<w:sz\b[^>]*w:val="(\d+)"/.exec(rPr)?.[1];
  if (sz !== undefined && Number(sz) <= 3) return "microscopic font size";
  const style = /<w:rStyle\b[^>]*w:val="([^"]+)"/.exec(rPr)?.[1];
  if (style && hiddenStyles.has(style)) return "hidden character style";
  return "";
}

function runText(run: string): string {
  let out = "";
  const re = /<w:(t|tab|br|cr|noBreakHyphen)\b[^>]*?(?:\/>|>([\s\S]*?)<\/w:t>)/g;
  for (let m; (m = re.exec(run)); ) {
    if (m[1] === "t") out += decodeXmlEntities(m[2] ?? "");
    else if (m[1] === "tab") out += " ";
    else if (m[1] === "noBreakHyphen") out += "-";
    else out += "\n";
  }
  return out;
}

/** WordprocessingML body -> parts. `where` labels the story (document, header, comment ...). */
function wordParts(xml: string, where: string, storyHidden: string, hiddenStyles: Set<string>, out: DocPart[]) {
  const visible: string[] = [];
  const paraRe = /<w:p\b[^>]*>([\s\S]*?)<\/w:p>/g;
  for (let p; (p = paraRe.exec(xml)); ) {
    const para = p[1]!;
    const pStyle = /<w:pStyle\b[^>]*w:val="([^"]+)"/.exec(para)?.[1];
    const paraHidden = pStyle && hiddenStyles.has(pStyle) ? "hidden paragraph style" : "";
    let vis = "";
    const hid = new Map<string, string>();
    const runRe = /<w:r\b[^>]*>([\s\S]*?)<\/w:r>/g;
    for (let r; (r = runRe.exec(para)); ) {
      const run = r[1]!;
      const rPr = /<w:rPr\b[^>]*>([\s\S]*?)<\/w:rPr>/.exec(run)?.[1] ?? "";
      const del = /<w:delText\b[^>]*>([\s\S]*?)<\/w:delText>/g;
      for (let d; (d = del.exec(run)); ) hid.set("deleted text (tracked change)", (hid.get("deleted text (tracked change)") ?? "") + decodeXmlEntities(d[1]!));
      const instr = /<w:instrText\b[^>]*>([\s\S]*?)<\/w:instrText>/g;
      for (let d; (d = instr.exec(run)); ) hid.set("field code", (hid.get("field code") ?? "") + decodeXmlEntities(d[1]!));
      const text = runText(run);
      if (!text) continue;
      const reason = storyHidden || paraHidden || runHiddenReason(rPr, hiddenStyles);
      if (reason) hid.set(reason, (hid.get(reason) ?? "") + text);
      else vis += text;
    }
    if (vis.trim()) visible.push(vis.trim());
    for (const [reason, text] of hid) if (text.trim().length > 1) out.push({ where, text: text.trim(), hidden: true, reason });
  }
  if (visible.length) out.push({ where, text: visible.join("\n\n"), hidden: false });
}

function hiddenStyleIds(stylesXml: string): Set<string> {
  const ids = new Set<string>();
  const re = /<w:style\b[^>]*w:styleId="([^"]+)"[^>]*>([\s\S]*?)<\/w:style>/g;
  for (let m; (m = re.exec(stylesXml)); ) {
    const rPr = /<w:rPr\b[^>]*>([\s\S]*?)<\/w:rPr>/.exec(m[2]!)?.[1] ?? "";
    if (rPr && runHiddenReason(rPr, new Set())) ids.add(m[1]!);
  }
  return ids;
}

function propsParts(xml: string, out: DocPart[]) {
  const re = /<(?:dc|cp|dcterms|meta|vt)?:?(title|subject|description|keywords|category|contentStatus|comments|lpwstr|user-defined|initial-creator|creator)\b[^>]*>([^<]{12,})<\//gi;
  const seen: string[] = [];
  for (let m; (m = re.exec(xml)); ) seen.push(`${m[1]}: ${decodeXmlEntities(m[2]!).trim()}`);
  if (seen.length) out.push({ where: "document properties", text: seen.join("\n"), hidden: true, reason: "metadata, not shown on the page" });
}

function externalTargets(relsXml: string): { type: string; target: string }[] {
  const out: { type: string; target: string }[] = [];
  const re = /<Relationship\b([^>]*)\/?>/g;
  for (let m; (m = re.exec(relsXml)); ) {
    const a = m[1]!;
    if (!/TargetMode="External"/i.test(a)) continue;
    const type = /Type="[^"]*\/([A-Za-z]+)"/.exec(a)?.[1] ?? "";
    const target = decodeXmlEntities(/Target="([^"]*)"/.exec(a)?.[1] ?? "");
    out.push({ type, target });
  }
  return out;
}

export function extractOffice(buf: Buffer, path: string): ExtractedDoc {
  const entries = listZip(buf);
  const byName = new Map<string, ZipEntry>(entries.map((e) => [e.name, e]));
  const budget = { left: TOTAL_BUDGET };
  const read = (name: string): string => {
    const e = byName.get(name);
    if (!e) return "";
    return readZipEntry(buf, e, budget)?.toString("utf8") ?? "";
  };
  const names = entries.map((e) => e.name);
  const numeric = (a: string, b: string) => a.localeCompare(b, "en", { numeric: true });
  const parts: DocPart[] = [];
  const active: DocActive[] = [];
  const notes: string[] = [];

  const format: ExtractedDoc["format"] = names.some((n) => n.startsWith("word/")) ? "docx" : names.some((n) => n.startsWith("ppt/")) ? "pptx" : names.some((n) => n.startsWith("xl/")) ? "xlsx" : "odf";
  if (format === "odf" && !byName.has("content.xml")) throw new Error("not an Office or OpenDocument file");

  // ---- active content common to OOXML
  const macro = names.find((n) => /vbaProject\.bin$/i.test(n));
  if (macro) active.push({ kind: "macro", detail: `${macro} (VBA macros)`, severity: "medium" });
  for (const n of names.filter((x) => /(^|\/)embeddings\/|oleObject\d*\.bin$/i.test(x)).slice(0, 5)) active.push({ kind: "embedded-file", detail: n, severity: "low" });
  for (const n of names.filter((x) => /\.rels$/i.test(x))) {
    for (const t of externalTargets(read(n))) {
      if (/attachedTemplate/i.test(t.type) && /^(?:https?|file|\\\\)/i.test(t.target)) active.push({ kind: "remote-template", detail: `loads a remote template: ${t.target}`, severity: "high" });
      else if (/oleObject|frame|subDocument|externalLink/i.test(t.type) && /^(?:https?|\\\\)/i.test(t.target)) active.push({ kind: "external-link", detail: `${t.type} -> ${t.target}`, severity: "medium" });
    }
  }

  if (format === "docx") {
    const hiddenStyles = hiddenStyleIds(read("word/styles.xml"));
    wordParts(read("word/document.xml"), "document text", "", hiddenStyles, parts);
    for (const n of names.filter((x) => /^word\/(header|footer)\d*\.xml$/.test(x)).sort(numeric)) wordParts(read(n), "header/footer", "", hiddenStyles, parts);
    for (const n of names.filter((x) => /^word\/(footnotes|endnotes)\.xml$/.test(x))) wordParts(read(n), "footnotes", "", hiddenStyles, parts);
    if (byName.has("word/comments.xml")) wordParts(read("word/comments.xml"), "review comments", "review comment, not part of the page", hiddenStyles, parts);
  } else if (format === "pptx") {
    const pres = read("ppt/presentation.xml");
    void pres;
    for (const n of names.filter((x) => /^ppt\/slides\/slide\d+\.xml$/.test(x)).sort(numeric)) {
      const xml = read(n);
      const hiddenSlide = /<p:sld\b[^>]*\bshow="0"/.test(xml);
      const text = [...xml.matchAll(/<a:p\b[^>]*>([\s\S]*?)<\/a:p>/g)].map((m) => [...m[1]!.matchAll(/<a:t\b[^>]*>([\s\S]*?)<\/a:t>/g)].map((t) => decodeXmlEntities(t[1]!)).join("")).filter((s) => s.trim()).join("\n");
      if (text.trim()) parts.push({ where: n.replace(/^ppt\/slides\//, "").replace(/\.xml$/, ""), text, hidden: hiddenSlide, reason: hiddenSlide ? "hidden slide" : undefined });
    }
    for (const n of names.filter((x) => /^ppt\/notesSlides\/notesSlide\d+\.xml$/.test(x)).sort(numeric)) {
      const xml = read(n);
      const text = [...xml.matchAll(/<a:t\b[^>]*>([\s\S]*?)<\/a:t>/g)].map((t) => decodeXmlEntities(t[1]!)).join(" ").replace(/\s+/g, " ").trim();
      if (text.length > 12) parts.push({ where: "speaker notes", text, hidden: true, reason: "speaker notes, not shown on slides" });
    }
    for (const n of names.filter((x) => /^ppt\/comments\/.+\.xml$/.test(x))) {
      const text = stripXml(read(n));
      if (text.length > 12) parts.push({ where: "comments", text, hidden: true, reason: "comment, not shown on slides" });
    }
  } else if (format === "xlsx") {
    const shared = read("xl/sharedStrings.xml");
    const strings = [...shared.matchAll(/<si\b[^>]*>([\s\S]*?)<\/si>/g)].map((m) => [...m[1]!.matchAll(/<t\b[^>]*>([\s\S]*?)<\/t>/g)].map((t) => decodeXmlEntities(t[1]!)).join(""));
    // Sheets in workbook order; inline strings live in the sheet XML itself.
    const wb = read("xl/workbook.xml");
    const rels = read("xl/_rels/workbook.xml.rels");
    const target = new Map<string, string>([...rels.matchAll(/<Relationship\b([^>]*)\/?>/g)].map((m) => [/Id="([^"]+)"/.exec(m[1]!)?.[1] ?? "", /Target="([^"]+)"/.exec(m[1]!)?.[1] ?? ""]));
    const seen = new Set<string>();
    for (const m of wb.matchAll(/<sheet\b([^>]*)\/?>/g)) {
      const a = m[1]!;
      const sheetName = decodeXmlEntities(/name="([^"]+)"/.exec(a)?.[1] ?? "sheet");
      const hiddenSheet = /state="(?:hidden|veryHidden)"/.test(a);
      const rid = /r:id="([^"]+)"/.exec(a)?.[1] ?? "";
      const file = "xl/" + (target.get(rid) ?? "").replace(/^\/?xl\//, "").replace(/^\//, "");
      if (!byName.has(file)) continue;
      seen.add(file);
      const xml = read(file);
      const cells: string[] = [];
      for (const c of xml.matchAll(/<c\b([^>]*)>([\s\S]*?)<\/c>/g)) {
        const type = /\bt="([^"]+)"/.exec(c[1]!)?.[1];
        if (type === "s") cells.push(strings[Number(/<v>(\d+)<\/v>/.exec(c[2]!)?.[1] ?? -1)] ?? "");
        else if (type === "inlineStr" || type === "str") cells.push([...c[2]!.matchAll(/<(?:t|v)\b[^>]*>([\s\S]*?)<\/(?:t|v)>/g)].map((t) => decodeXmlEntities(t[1]!)).join(""));
      }
      const text = cells.filter((x) => x.trim()).join("\n");
      if (hiddenSheet) notes.push(`hidden sheet: ${sheetName}`);
      if (text) parts.push({ where: `sheet "${sheetName}"`, text, hidden: hiddenSheet, reason: hiddenSheet ? "hidden worksheet" : undefined });
    }
    // Shared strings no visible sheet refers to (orphans) are still returned by naive extractors.
    if (!seen.size && strings.some((x) => x.trim())) parts.push({ where: "cell text", text: strings.filter((x) => x.trim()).join("\n"), hidden: false });
    for (const n of names.filter((x) => /^xl\/comments\d*\.xml$|^xl\/threadedComments\//.test(x))) {
      const text = stripXml(read(n));
      if (text.length > 12) parts.push({ where: "cell comments", text, hidden: true, reason: "cell comment, shown only on hover" });
    }
  } else {
    const content = read("content.xml");
    const paras = [...content.matchAll(/<text:(?:p|h)\b[^>]*>([\s\S]*?)<\/text:(?:p|h)>/g)].map((m) => stripXml(m[1]!)).filter(Boolean);
    if (paras.length) parts.push({ where: "document text", text: paras.join("\n\n"), hidden: false });
    const notesText = [...content.matchAll(/<office:annotation\b[^>]*>([\s\S]*?)<\/office:annotation>/g)].map((m) => stripXml(m[1]!)).filter(Boolean).join("\n");
    if (notesText) parts.push({ where: "comments", text: notesText, hidden: true, reason: "comment, not part of the page" });
    propsParts(read("meta.xml"), parts);
  }

  if (format !== "odf") {
    propsParts(read("docProps/core.xml"), parts);
    propsParts(read("docProps/custom.xml"), parts);
  }
  if (budget.left <= 0) notes.push("document is larger than the extraction budget; only part of it was scanned");
  void path;
  return { format, parts, active, notes };
}
