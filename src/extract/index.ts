import { extractOffice } from "./office.js";
import { extractPdf } from "./pdf.js";
import { DOC_EXT, type ExtractedDoc } from "./types.js";

export { DOC_EXT } from "./types.js";
export type { DocActive, DocPart, ExtractedDoc } from "./types.js";

/** Extract text from a PDF / Office / OpenDocument file. Throws if the file cannot be parsed. */
export function extractDocument(path: string, buf: Buffer): ExtractedDoc {
  if (/\.pdf$/i.test(path) || buf.subarray(0, 8).toString("latin1").includes("%PDF-")) return extractPdf(buf);
  return extractOffice(buf, path);
}

export function isDocument(path: string): boolean {
  return DOC_EXT.test(path);
}
