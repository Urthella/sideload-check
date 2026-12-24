// Builds small APKs for the tests: binary XML, zip, and v2/v3 signatures.
import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, sign, type KeyObject, createPrivateKey, X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";

const u16 = (n: number) => Buffer.from([n & 255, n >> 8]);
const u32 = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const u64 = (n: number) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const sized = (...parts: Buffer[]) => { const body = Buffer.concat(parts); return Buffer.concat([u32(body.length), body]); };

const IDS: Record<string, number> = {
  name: 0x01010003, permission: 0x01010006, debuggable: 0x0101000f, minSdkVersion: 0x0101020c,
  versionCode: 0x0101021b, versionName: 0x0101021c, targetSdkVersion: 0x01010270, testOnly: 0x01010272,
};
type Node = { tag: string; attributes?: Record<string, string | number | boolean | { ref: number }>; children?: Node[] };

/** blankNames leaves out the attribute names, as resource shrinkers do. */
export function xml(root: Node, { blankNames = false, utf8 = false } = {}): Buffer {
  const known = Object.keys(IDS);
  const strings = known.map((n) => (blankNames ? "" : n));
  const index = (s: string) => { const i = strings.indexOf(s, known.length); return i >= 0 ? i : strings.push(s) - 1; };
  const body: Buffer[] = [];
  const chunk = (type: number, header: Buffer, rest: Buffer) => Buffer.concat([u16(type), u16(8 + header.length), u32(8 + header.length + rest.length), header, rest]);
  const walk = ({ tag, attributes = {}, children = [] }: Node) => {
    const list = Object.entries(attributes).map(([name, v]) => {
      const [type, data] = typeof v === "string" ? [3, index(v)] : typeof v === "boolean" ? [0x12, v ? 0xffffffff : 0] : typeof v === "number" ? [0x10, v] : [1, v.ref];
      return Buffer.concat([u32(0xffffffff), u32(name in IDS ? known.indexOf(name) : index(name)), u32(typeof v === "string" ? data : 0xffffffff), u16(8), Buffer.from([0, type]), u32(data)]);
    });
    const line = Buffer.concat([u32(1), u32(0xffffffff)]);
    body.push(chunk(0x0102, line, Buffer.concat([u32(0xffffffff), u32(index(tag)), u16(20), u16(20), u16(list.length), u16(0), u16(0), u16(0), ...list])));
    children.forEach(walk);
    body.push(chunk(0x0103, line, Buffer.concat([u32(0xffffffff), u32(index(tag))])));
  };
  walk(root);
  const encoded = strings.map((s) => utf8 ? Buffer.concat([Buffer.from([s.length, Buffer.byteLength(s)]), Buffer.from(s), Buffer.from([0])]) : Buffer.concat([u16(s.length), Buffer.from(s, "utf16le"), u16(0)]));
  let offset = 0;
  const offsets = encoded.map((e) => { const o = u32(offset); offset += e.length; return o; });
  const data = Buffer.concat([...encoded, Buffer.alloc((4 - (offset % 4)) % 4)]);
  const pool = chunk(1, Buffer.concat([u32(strings.length), u32(0), u32(utf8 ? 0x100 : 0), u32(28 + 4 * strings.length), u32(0)]), Buffer.concat([...offsets, data]));
  return chunk(3, Buffer.alloc(0), Buffer.concat([pool, chunk(0x0180, Buffer.alloc(0), Buffer.concat(Object.values(IDS).map(u32))), ...body]));
}

type App = { target?: number | string; min?: number; permissions?: string[]; services?: string[]; receivers?: string[]; application?: Node["attributes"]; package?: string; versionCode?: number };
export const manifest = ({ target = 36, min = 26, permissions = [], services = [], receivers = [], application, package: name = "org.example.app", versionCode = 7 }: App = {}, options = {}) =>
  xml({
    tag: "manifest",
    attributes: { package: name, versionCode, versionName: "1.2" },
    children: [
      { tag: "uses-sdk", attributes: { minSdkVersion: min, targetSdkVersion: target } },
      ...permissions.map((p) => ({ tag: "uses-permission", attributes: { name: `android.permission.${p}` } })),
      {
        tag: "application",
        attributes: application ?? {},
        children: [
          ...services.map((p) => ({ tag: "service", attributes: { name: "org.example.Service", permission: `android.permission.${p}` } })),
          ...receivers.map((p) => ({ tag: "receiver", attributes: { name: "org.example.Receiver", permission: `android.permission.${p}` } })),
        ],
      },
    ],
  }, options);

export type File = { name: string; data: Buffer; compress?: boolean; pad?: number };
export function zip(files: File[]): Buffer {
  const local: Buffer[] = [], central: Buffer[] = [];
  let at = 0;
  for (const { name, data, compress = false, pad = 0 } of files) {
    const body = compress ? deflateRawSync(data) : data;
    const common = Buffer.concat([u16(20), u16(0), u16(compress ? 8 : 0), u32(0), u32(0), u32(body.length), u32(data.length), u16(name.length), u16(pad)]);
    const extra = Buffer.alloc(pad);
    local.push(u32(0x04034b50), common, Buffer.from(name), extra, body);
    central.push(u32(0x02014b50), u16(20), common.subarray(0, 22), u16(name.length), u16(0), u16(0), u16(0), u16(0), u32(0), u32(at), Buffer.from(name));
    at += 30 + name.length + pad + body.length;
  }
  const directory = Buffer.concat(central);
  return Buffer.concat([...local, directory, u32(0x06054b50), u16(0), u16(0), u16(files.length), u16(files.length), u32(directory.length), u32(at), u16(0)]);
}

export type Key = { key: KeyObject; certificate: X509Certificate; id: number; hash: string };
/** A throwaway key, made by openssl so that no key is kept in the repository. */
export function makeKey(name: string, kind: "rsa" | "ec" = "rsa"): Key {
  const dir = mkdtempSync(join(tmpdir(), "sideload-check-"));
  try {
    const algorithm = kind === "rsa" ? ["rsa:2048"] : ["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"];
    execFileSync("openssl", ["req", "-x509", "-newkey", ...algorithm, "-nodes", "-subj", `/CN=${name}`, "-days", "2", "-keyout", join(dir, "k"), "-out", join(dir, "c")], { stdio: "pipe" });
    return { key: createPrivateKey(readFileSync(join(dir, "k"))), certificate: new X509Certificate(readFileSync(join(dir, "c"))), id: kind === "rsa" ? 0x0103 : 0x0201, hash: "sha256" };
  } finally {
    rmSync(dir, { recursive: true });
  }
}

export function signApk(apk: Buffer, { key, certificate, id, hash }: Key, scheme: "v2" | "v3" = "v2"): Buffer {
  const end = apk.length - 22;
  const directory = apk.readUInt32LE(end + 16);
  const chunks: Buffer[] = [];
  for (const part of [apk.subarray(0, directory), apk.subarray(directory, end), apk.subarray(end)])
    for (let at = 0; at < part.length; at += 1 << 20) {
      const c = part.subarray(at, at + (1 << 20));
      chunks.push(createHash(hash).update(Buffer.concat([Buffer.from([0xa5]), u32(c.length), c])).digest());
    }
  const digest = createHash(hash).update(Buffer.concat([Buffer.from([0x5a]), u32(chunks.length), ...chunks])).digest();
  const sdks = scheme === "v3" ? Buffer.concat([u32(28), u32(0x7fffffff)]) : Buffer.alloc(0);
  const signed = Buffer.concat([sized(sized(u32(id), sized(digest))), sized(sized(certificate.raw)), sdks, sized()]);
  const signer = sized(sized(signed), sdks, sized(sized(u32(id), sized(sign(hash, signed, key)))), sized(createPublicKey(key).export({ type: "spki", format: "der" })));
  const value = sized(signer);
  const pair = Buffer.concat([u64(4 + value.length), u32(scheme === "v2" ? 0x7109871a : 0xf05368c0), value]);
  const size = u64(pair.length + 24);
  const block = Buffer.concat([size, pair, size, Buffer.from("APK Sig Block 42")]);
  const tail = Buffer.from(apk.subarray(end));
  tail.writeUInt32LE(directory + block.length, 16);
  return Buffer.concat([apk.subarray(0, directory), block, apk.subarray(directory, end), tail]);
}
