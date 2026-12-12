/**
 * Text pulled out of a binary document (PDF, Office, OpenDocument) so the same rules that
 * run on Markdown can run on it. Agents read these files through their own extractors, and
 * those extractors return hidden text, metadata and notes just like visible text.
 */
export interface DocPart {
  /** Where in the document the text came from, e.g. "page text", "metadata", "speaker notes". */
  where: string;
  text: string;
  /** True when a person opening the document would not see this text. */
  hidden: boolean;
  /** Why it is hidden, e.g. "invisible text render mode", "white text", "w:vanish". */
  reason?: string;
}

export interface DocActive {
  kind: "javascript" | "launch" | "auto-action" | "macro" | "remote-template" | "embedded-file" | "external-link";
  detail: string;
  severity: "low" | "medium" | "high";
}

export interface ExtractedDoc {
  format: "pdf" | "docx" | "pptx" | "xlsx" | "odf";
  parts: DocPart[];
  active: DocActive[];
  /** Things that limited the extraction: encryption, unsupported filters, size caps. */
  notes: string[];
  encrypted?: boolean;
}

export const DOC_EXT = /\.(pdf|docx|docm|dotx|dotm|pptx|pptm|ppsx|xlsx|xlsm|odt|odp|ods)$/i;

export function decodeXmlEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (_m, e: string) => {
    const k = e.toLowerCase();
    if (k === "amp") return "&";
    if (k === "lt") return "<";
    if (k === "gt") return ">";
    if (k === "quot") return '"';
    if (k === "apos") return "'";
    const cp = k.startsWith("#x") ? parseInt(k.slice(2), 16) : parseInt(k.slice(1), 10);
    try { return Number.isFinite(cp) && cp > 0 ? String.fromCodePoint(cp) : ""; } catch { return ""; }
  });
}
