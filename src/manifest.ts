// Android's binary XML: https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/libs/androidfw/include/androidfw/ResourceTypes.h
const STRING_POOL = 0x0001, RESOURCE_MAP = 0x0180, START_ELEMENT = 0x0102, END_ELEMENT = 0x0103, XML = 0x0003;
const TYPE_REFERENCE = 0x01, TYPE_STRING = 0x03, TYPE_BOOLEAN = 0x12;
const NO_STRING = 0xffffffff;

// Attributes are found by resource id, because shrinkers may blank their names.
const ATTRIBUTE: Record<number, string> = {
  0x01010003: "name", 0x01010006: "permission", 0x0101000f: "debuggable", 0x0101020c: "minSdkVersion",
  0x0101021b: "versionCode", 0x0101021c: "versionName", 0x01010270: "targetSdkVersion", 0x01010272: "testOnly",
};

/** A value kept in a resource table, which this tool does not read. */
export type Reference = { resource: string };
type Value = string | number | boolean | Reference;
type Element = { path: string; attributes: Record<string, Value> };

export type Manifest = {
  package: string;
  versionCode: number;
  versionName: Value | undefined;
  minSdk: Value;
  targetSdk: Value;
  debuggable: Value;
  testOnly: Value;
  permissions: string[];
  /** Services and receivers with the permission a caller needs to bind them. */
  components: { name: string; permission: Value }[];
};

export function readManifest(bytes: Buffer): Manifest {
  const elements = readElements(bytes);
  const root = elements.find((e) => e.path === "manifest");
  if (!root) throw Error("not an APK: the manifest has no <manifest>");
  const all = (path: string) => elements.filter((e) => e.path === `manifest/${path}`).map((e) => e.attributes);
  const sdk = Object.assign({}, ...all("uses-sdk"));
  const app = Object.assign({}, ...all("application"));
  const minSdk = sdk.minSdkVersion ?? 1;
  return {
    package: String(root.attributes.package),
    versionCode: Number(root.attributes.versionCode ?? 0),
    versionName: root.attributes.versionName,
    minSdk,
    targetSdk: sdk.targetSdkVersion ?? minSdk,
    debuggable: app.debuggable ?? false,
    testOnly: app.testOnly ?? false,
    permissions: [...new Set([...all("uses-permission"), ...all("uses-permission-sdk-23")].map((a) => String(a.name)))],
    components: [...all("application/service"), ...all("application/receiver")]
      .filter((a) => a.permission !== undefined)
      .map((a) => ({ name: String(a.name), permission: a.permission! })),
  };
}

function readElements(bytes: Buffer): Element[] {
  if (bytes.length < 8 || bytes.readUInt16LE(0) !== XML) throw Error("not an APK: AndroidManifest.xml is not binary XML");
  let strings: string[] = [];
  let ids: number[] = [];
  const open: string[] = [];
  const elements: Element[] = [];
  const text = (index: number) => {
    if (strings[index] === undefined) throw Error("broken manifest: missing string");
    return strings[index];
  };

  for (let at = bytes.readUInt16LE(2); at + 8 <= bytes.length; ) {
    const type = bytes.readUInt16LE(at);
    const header = bytes.readUInt16LE(at + 2);
    const size = bytes.readUInt32LE(at + 4);
    if (size < 8 || at + size > bytes.length) throw Error("broken manifest: bad chunk size");
    const chunk = bytes.subarray(at, at + size);
    if (type === STRING_POOL) strings = readStrings(chunk);
    else if (type === RESOURCE_MAP) ids = Array.from({ length: (size - header) / 4 }, (_, i) => chunk.readUInt32LE(header + 4 * i));
    else if (type === START_ELEMENT) {
      open.push(text(chunk.readUInt32LE(header + 4)));
      const attributes: Record<string, Value> = {};
      const first = header + chunk.readUInt16LE(header + 8);
      const step = chunk.readUInt16LE(header + 10);
      for (let i = 0; i < chunk.readUInt16LE(header + 12); i++) {
        const a = first + i * step;
        const name = chunk.readUInt32LE(a + 4);
        const known = ATTRIBUTE[ids[name] ?? 0] ?? (text(name) === "package" ? "package" : undefined);
        if (known) attributes[known] = readValue(chunk, a, text);
      }
      elements.push({ path: open.join("/"), attributes });
    } else if (type === END_ELEMENT) open.pop();
    at += size;
  }
  return elements;
}

function readValue(chunk: Buffer, at: number, text: (index: number) => string): Value {
  const type = chunk.readUInt8(at + 15);
  const data = chunk.readUInt32LE(at + 16);
  if (type === TYPE_STRING) return text(data);
  if (type === TYPE_BOOLEAN) return data !== 0;
  if (type === TYPE_REFERENCE) return { resource: `@0x${data.toString(16).padStart(8, "0")}` };
  const raw = chunk.readUInt32LE(at + 8);
  return raw === NO_STRING ? data : /^\d+$/.test(text(raw)) ? Number(text(raw)) : data;
}

function readStrings(chunk: Buffer): string[] {
  const header = chunk.readUInt16LE(2);
  const count = chunk.readUInt32LE(8);
  const utf8 = (chunk.readUInt32LE(16) & 0x100) !== 0;
  const start = chunk.readUInt32LE(20);
  if (header + 4 * count > chunk.length) throw Error("broken manifest: bad string pool");
  return Array.from({ length: count }, (_, i) => {
    let at = start + chunk.readUInt32LE(header + 4 * i);
    if (utf8) {
      at += chunk.readUInt8(at) & 0x80 ? 2 : 1; // length in UTF-16 units, not needed
      let length = chunk.readUInt8(at++);
      if (length & 0x80) length = ((length & 0x7f) << 8) | chunk.readUInt8(at++);
      return chunk.toString("utf8", at, at + length);
    }
    let length = chunk.readUInt16LE(at);
    at += 2;
    if (length & 0x8000) {
      length = ((length & 0x7fff) << 16) | chunk.readUInt16LE(at);
      at += 2;
    }
    return chunk.toString("utf16le", at, at + 2 * length);
  });
}
