import { constants, createHash, createPublicKey, verify, X509Certificate, type KeyObject } from "node:crypto";
import type { Zip } from "./zip.ts";

// https://source.android.com/docs/security/features/apksigning/v2 and /v3
const SCHEMES = { v2: 0x7109871a, v3: 0xf05368c0, "v3.1": 0x1b93ad61 } as const;
type Scheme = keyof typeof SCHEMES;

type Algorithm = { hash: "sha256" | "sha512"; pss?: true };
const ALGORITHMS: Record<number, Algorithm> = {
  0x0101: { hash: "sha256", pss: true }, 0x0102: { hash: "sha512", pss: true },
  0x0103: { hash: "sha256" }, 0x0104: { hash: "sha512" }, // RSA PKCS#1
  0x0201: { hash: "sha256" }, 0x0202: { hash: "sha512" }, // ECDSA
  0x0301: { hash: "sha256" }, // DSA
};

export type Certificate = { subject: string; sha256: string };
export type Signature = {
  schemes: ("v1" | Scheme)[];
  /** Of the newest scheme that every Android version since 9 reads. Empty when the APK only has v1. */
  certificates: Certificate[];
  /** Why the signature does not hold, if it does not. */
  problem?: string;
  /** Schemes whose algorithms this tool does not know, so it cannot say whether they hold. */
  unread: Scheme[];
};

export function readSignature(zip: Zip): Signature {
  const names = [...zip.entries.keys()];
  const schemes: Signature["schemes"] = [];
  // shortcut: v1 is only seen, not verified; it matters on Android 6 and older
  if (names.includes("META-INF/MANIFEST.MF") && names.some((n) => /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(n))) schemes.push("v1");

  let certificates: Certificate[] = [];
  const unread: Scheme[] = [];
  try {
    const block = findBlock(zip);
    for (const scheme of ["v2", "v3", "v3.1"] as const) {
      const value = block?.values.get(SCHEMES[scheme]);
      if (!value) continue;
      schemes.push(scheme);
      const found = checkSigners(scheme, value, zip, block!.start);
      if (!found) unread.push(scheme);
      else if (scheme !== "v3.1") certificates = found;
    }
  } catch (e) {
    return { schemes, certificates, unread, problem: (e as Error).message };
  }
  return { schemes, certificates, unread };
}

function findBlock({ bytes, directory }: Zip): { start: number; values: Map<number, Buffer> } | undefined {
  if (directory < 32 || bytes.toString("latin1", directory - 16, directory) !== "APK Sig Block 42") return;
  const size = Number(bytes.readBigUInt64LE(directory - 24));
  const start = directory - size - 8;
  if (start < 0 || Number(bytes.readBigUInt64LE(start)) !== size) throw Error("the APK Signing Block is broken");
  const values = new Map<number, Buffer>();
  for (let at = start + 8; at < directory - 24; ) {
    const length = Number(bytes.readBigUInt64LE(at));
    if (length < 4 || at + 8 + length > directory - 24) throw Error("the APK Signing Block is broken");
    values.set(bytes.readUInt32LE(at + 8), bytes.subarray(at + 12, at + 8 + length));
    at += 8 + length;
  }
  return { start, values };
}

function checkSigners(scheme: Scheme, value: Buffer, zip: Zip, blockStart: number): Certificate[] | undefined {
  const signers = new Reader(value).sized().items();
  if (!signers.length) throw Error(`the ${scheme} signature has no signer`);
  const found = signers.map((signer) => {
    const signed = signer.sized();
    if (scheme !== "v2") signer.skip(8); // the Android versions this signer is for
    const signatures = signer.sized().items().map((s) => ({ id: s.u32(), bytes: s.sized().rest() }));
    const key = createPublicKey({ key: signer.sized().rest(), format: "der", type: "spki" });

    const signedBytes = signed.rest();
    const digests = new Map(signed.sized().items().map((d) => [d.u32(), d.sized().rest()] as const));
    const certificates = signed.sized().items().map((c) => new X509Certificate(c.rest()));

    const known = signatures.filter((s) => ALGORITHMS[s.id]);
    if (!known.length) return;
    for (const { id, bytes } of known) {
      if (!verified(ALGORITHMS[id]!, signedBytes, key, bytes)) throw Error(`the ${scheme} signature does not match its key`);
      const digest = digests.get(id);
      if (!digest?.equals(contentDigest(zip, blockStart, ALGORITHMS[id]!.hash))) throw Error(`the file was changed after it was signed (${scheme})`);
    }
    const own = certificates[0];
    if (!own?.publicKey.equals(key)) throw Error(`the ${scheme} certificate belongs to another key`);
    return { subject: own.subject.replaceAll("\n", ", "), sha256: own.fingerprint256 };
  });
  return found.every((c) => c !== undefined) ? found : undefined;
}

function verified({ hash, pss }: Algorithm, data: Buffer, key: KeyObject, signature: Buffer): boolean {
  const options = pss ? { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: hash === "sha256" ? 32 : 64 } : key;
  return verify(hash, data, options, signature);
}

/** The digest of the whole file except the signing block, taken over 1 MB chunks. */
function contentDigest({ bytes, directory, end }: Zip, blockStart: number, hash: Algorithm["hash"]): Buffer {
  const tail = Buffer.from(bytes.subarray(end));
  tail.writeUInt32LE(blockStart, 16); // signed as if the block were not there
  const chunks: Buffer[] = [];
  for (const part of [bytes.subarray(0, blockStart), bytes.subarray(directory, end), tail])
    for (let at = 0; at < part.length; at += 1 << 20) {
      const chunk = part.subarray(at, at + (1 << 20));
      chunks.push(createHash(hash).update(Buffer.from([0xa5])).update(u32(chunk.length)).update(chunk).digest());
    }
  return createHash(hash).update(Buffer.from([0x5a])).update(u32(chunks.length)).update(Buffer.concat(chunks)).digest();
}

const u32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
};

/** Reads the length-prefixed fields the signature schemes are made of. */
class Reader {
  private at = 0;
  private readonly bytes: Buffer;
  constructor(bytes: Buffer) {
    this.bytes = bytes;
  }
  u32() {
    this.skip(4);
    return this.bytes.readUInt32LE(this.at - 4);
  }
  skip(length: number) {
    if (this.at + length > this.bytes.length) throw Error("the signature is cut short");
    this.at += length;
  }
  sized() {
    const length = this.u32();
    this.skip(length);
    return new Reader(this.bytes.subarray(this.at - length, this.at));
  }
  items() {
    const all: Reader[] = [];
    while (this.at < this.bytes.length) all.push(this.sized());
    return all;
  }
  rest() {
    return this.bytes.subarray(this.at);
  }
}
