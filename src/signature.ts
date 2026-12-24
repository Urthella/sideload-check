import { constants, createHash, createPublicKey, verify, X509Certificate, type KeyObject } from "node:crypto";
import { unpack, type Zip } from "./zip.ts";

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
const VERITY = [0x0421, 0x0423, 0x0425]; // valid on Android, but over a digest tree this tool does not build

export type Certificate = { subject: string; sha256: string };
export type Signature = {
  schemes: ("v1" | Scheme)[];
  /** Of the newest scheme that every Android version since 9 reads. Empty when the APK only has v1. */
  certificates: Certificate[];
  /** Why Android refuses the signature, if it does. */
  problem?: string;
  unchecked: string[];
};

export function readSignature(zip: Zip): Signature {
  const signature: Signature = { schemes: [], certificates: [], unchecked: [] };
  const { schemes, unchecked } = signature;
  const metaInf = [...zip.entries.values()].filter((e) => /^META-INF\/[^/]+\.(SF|RSA|DSA|EC)$/i.test(e.name));
  if (zip.entries.has("META-INF/MANIFEST.MF") && metaInf.some((e) => !/SF$/i.test(e.name))) schemes.push("v1");

  try {
    const block = findBlock(zip);
    for (const scheme of ["v2", "v3", "v3.1"] as const) {
      const value = block?.values.get(SCHEMES[scheme]);
      if (!value) continue;
      schemes.push(scheme);
      const found = checkSigners(scheme, value, zip, block!.start);
      if (!found) unchecked.push(`the ${scheme} signature is of the fs-verity kind, which this tool does not verify`);
      else if (scheme !== "v3.1") signature.certificates = found;
    }
  } catch (e) {
    signature.problem = (e as Error).message;
  }

  if (schemes.length === 1 && schemes[0] === "v1") {
    // shortcut: v1 is not verified; do it when people still release APKs that have nothing newer
    unchecked.push("the v1 signature, the only one this APK has, is not verified");
    const lists = metaInf.filter((e) => /SF$/i.test(e.name)).map((e) => unpack(zip, e).toString("latin1"));
    if (lists.some((list) => /^X-Android-APK-Signed:.*[23]/m.test(list)))
      signature.problem = "the v1 signature says there is a v2 or v3 signature too, and it is gone, as when zipalign runs after signing";
  }
  return signature;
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
  const signers = new FieldReader(value).sized().items();
  if (!signers.length) throw Error(`the ${scheme} signature has no signer`);
  const contentDigests: Partial<Record<Algorithm["hash"], Buffer>> = {};
  const found = signers.map((signer) => {
    const signed = signer.sized();
    const versions = scheme === "v2" ? undefined : [signer.u32(), signer.u32()];
    const signatures = signer.sized().items().map((s) => ({ id: s.u32(), bytes: s.sized().rest() }));
    const key = createPublicKey({ key: signer.sized().rest(), format: "der", type: "spki" });

    const signedBytes = signed.rest();
    const digests = new Map(signed.sized().items().map((d) => [d.u32(), d.sized().rest()] as const));
    const certificates = signed.sized().items().map((c) => new X509Certificate(c.rest()));
    if (versions && (signed.u32() !== versions[0] || signed.u32() !== versions[1])) throw Error(`the ${scheme} signature names other Android versions than its signed part`);
    if (signatures.map((s) => s.id).join() !== [...digests.keys()].join()) throw Error(`the ${scheme} signature and its digests use different algorithms`);

    const known = signatures.filter((s) => ALGORITHMS[s.id]);
    if (!known.length) {
      if (signatures.some((s) => VERITY.includes(s.id))) return;
      throw Error(`the ${scheme} signature uses no algorithm Android knows`);
    }
    for (const { id, bytes } of known) {
      if (!verified(ALGORITHMS[id]!, signedBytes, key, bytes)) throw Error(`the ${scheme} signature does not match its key`);
      const { hash } = ALGORITHMS[id]!;
      contentDigests[hash] ??= contentDigest(zip, blockStart, hash);
      if (!digests.get(id)?.equals(contentDigests[hash])) throw Error(`the file was changed after it was signed (${scheme})`);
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

class FieldReader {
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
    return new FieldReader(this.bytes.subarray(this.at - length, this.at));
  }
  items() {
    const all: FieldReader[] = [];
    while (this.at < this.bytes.length) all.push(this.sized());
    return all;
  }
  rest() {
    return this.bytes.subarray(this.at);
  }
}
