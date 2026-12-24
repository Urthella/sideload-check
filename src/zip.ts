import { inflateRawSync } from "node:zlib";

export type Entry = { name: string; compressed: boolean; start: number; size: number; length: number };
export type Zip = { bytes: Buffer; entries: Map<string, Entry>; directory: number; end: number };

const MAX_FILE = 16 << 20; // shortcut: only the manifest and v1 signature lists are unpacked; raise it if a real one is larger

export function readZip(bytes: Buffer): Zip {
  const end = findEnd(bytes);
  const count = bytes.readUInt16LE(end + 10);
  const directory = bytes.readUInt32LE(end + 16);
  // shortcut: no ZIP64, which only a file with 65,535 entries or 4 GB needs
  if (count === 0xffff || directory === 0xffffffff) throw Error("this tool does not read ZIP64 files");
  if (directory + bytes.readUInt32LE(end + 12) !== end) throw Error("broken zip file: the central directory does not end where the end record starts");

  const entries = new Map<string, Entry>();
  for (let at = directory, i = 0; i < count; i++) {
    if (at + 46 > end || bytes.readUInt32LE(at) !== 0x02014b50) throw Error("broken zip file: bad central directory entry");
    const nameLength = bytes.readUInt16LE(at + 28);
    const name = bytes.toString("utf8", at + 46, at + 46 + nameLength);
    // Two files with one name is how an APK shows one manifest to a checker and another to the phone.
    if (entries.has(name)) throw Error(`broken zip file: ${name} is in it twice`);
    const local = bytes.readUInt32LE(at + 42);
    if (local + 30 > directory || bytes.readUInt32LE(local) !== 0x04034b50) throw Error(`broken zip file: no local header for ${name}`);
    entries.set(name, {
      name,
      compressed: bytes.readUInt16LE(at + 10) !== 0,
      start: local + 30 + bytes.readUInt16LE(local + 26) + bytes.readUInt16LE(local + 28),
      size: bytes.readUInt32LE(at + 20),
      length: bytes.readUInt32LE(at + 24),
    });
    at += 46 + nameLength + bytes.readUInt16LE(at + 30) + bytes.readUInt16LE(at + 32);
  }
  return { bytes, entries, directory, end };
}

export function unpack(zip: Zip, entry: Entry): Buffer {
  const data = zip.bytes.subarray(entry.start, entry.start + entry.size);
  const out = entry.compressed ? inflateRawSync(data, { maxOutputLength: MAX_FILE }) : data;
  if (out.length !== entry.length) throw Error(`broken zip file: ${entry.name} has the wrong length`);
  return out;
}

function findEnd(bytes: Buffer): number {
  for (let at = bytes.length - 22; at >= 0 && at >= bytes.length - 22 - 0xffff; at--)
    if (bytes.readUInt32LE(at) === 0x06054b50 && at + 22 + bytes.readUInt16LE(at + 20) === bytes.length) return at;
  throw Error("not an APK: this is not a zip file");
}
