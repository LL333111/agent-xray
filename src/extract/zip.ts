/**
 * Minimal read-only ZIP reader (stored + deflate), enough for OOXML / OpenDocument containers.
 * No dependencies. Guards against zip bombs with per-entry and total output caps.
 */
import { inflateRawSync } from "node:zlib";

export interface ZipEntry {
  name: string;
  method: number;
  compressedSize: number;
  size: number;
  offset: number;
}

const MAX_ENTRIES = 5000;
const MAX_ENTRY_BYTES = 24 * 1024 * 1024;

export function listZip(buf: Buffer): ZipEntry[] {
  // End of central directory: search backwards (comment may follow it).
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 65535); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("not a zip archive");
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  const out: ZipEntry[] = [];
  for (let i = 0; i < count && i < MAX_ENTRIES; i++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) break;
    const method = buf.readUInt16LE(p + 10);
    const compressedSize = buf.readUInt32LE(p + 20);
    const size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const offset = buf.readUInt32LE(p + 42);
    const name = buf.toString("utf8", p + 46, p + 46 + nameLen);
    out.push({ name, method, compressedSize, size, offset });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return out;
}

export function readZipEntry(buf: Buffer, e: ZipEntry, budget: { left: number }): Buffer | null {
  const p = e.offset;
  if (p + 30 > buf.length || buf.readUInt32LE(p) !== 0x04034b50) return null;
  const start = p + 30 + buf.readUInt16LE(p + 26) + buf.readUInt16LE(p + 28);
  const raw = buf.subarray(start, start + e.compressedSize);
  const cap = Math.min(MAX_ENTRY_BYTES, budget.left);
  if (cap <= 0) return null;
  try {
    let data: Buffer;
    if (e.method === 0) data = raw.length > cap ? raw.subarray(0, cap) : raw;
    else if (e.method === 8) data = inflateRawSync(raw, { maxOutputLength: cap });
    else return null;
    budget.left -= data.length;
    return data;
  } catch {
    return null;
  }
}
