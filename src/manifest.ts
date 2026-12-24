// Android's binary XML: https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/libs/androidfw/include/androidfw/ResourceTypes.h
const STRING_POOL = 0x0001, RESOURCE_MAP = 0x0180, START_ELEMENT = 0x0102, END_ELEMENT = 0x0103, XML = 0x0003;
const TYPE_REFERENCE = 0x01, TYPE_STRING = 0x03;
const ATTRIBUTE_SIZE = 20;
const DEEPEST = 4; // manifest/application/service/intent-filter

// Attributes are found by resource id, because shrinkers may blank their names.
const ATTRIBUTE: Record<number, string> = {
  0x01010003: "name", 0x01010006: "permission", 0x0101000f: "debuggable", 0x01010010: "exported",
  0x0101020c: "minSdkVersion", 0x0101021b: "versionCode", 0x0101021c: "versionName", 0x01010270: "targetSdkVersion",
  0x01010271: "maxSdkVersion", 0x01010272: "testOnly", 0x01010591: "isSplitRequired", 0x0101064e: "requiredSplitTypes",
};
const PLAIN_ATTRIBUTES = ["package", "split"];

/** A value kept in a resource table, which this tool does not read. */
export type Reference = { resource: string };
export type Value = string | number | Reference;
type Element = { path: string; attributes: Record<string, Value>; children: Set<string> };

export type Component = {
  name: string;
  /** What a caller needs to bind it. */
  permission: Value | undefined;
  exported: Value | undefined;
  hasIntentFilter: boolean;
};

export type Manifest = {
  package: string;
  versionCode: Value;
  versionName: Value;
  minSdk: Value;
  targetSdk: Value;
  debuggable: Value;
  testOnly: Value;
  /** This file is one part of an app, or needs its other parts. */
  split: boolean;
  permissions: { name: string; maxSdk: Value | undefined }[];
  components: Component[];
};

export const show = (value: Value) => (typeof value === "object" ? value.resource : String(value));

export function readManifest(bytes: Buffer): Manifest {
  const elements = readElements(bytes);
  const all = (path: string) => elements.filter((e) => e.path === path);
  const attributes = (path: string): Record<string, Value> => Object.assign({}, ...all(path).map((e) => e.attributes));
  const root = attributes("manifest");
  const sdk = attributes("manifest/uses-sdk");
  const app = attributes("manifest/application");
  if (typeof root.package !== "string") throw Error("broken manifest: no package name");
  const minSdk = sdk.minSdkVersion ?? 1;
  return {
    package: root.package,
    versionCode: root.versionCode ?? 0,
    versionName: root.versionName ?? "",
    minSdk,
    targetSdk: sdk.targetSdkVersion ?? minSdk,
    debuggable: app.debuggable ?? 0,
    testOnly: app.testOnly ?? 0,
    split: root.split !== undefined || root.requiredSplitTypes !== undefined || (root.isSplitRequired ?? 0) !== 0,
    permissions: ["uses-permission", "uses-permission-sdk-23"]
      .flatMap((tag) => all(`manifest/${tag}`))
      .flatMap(({ attributes: a }) => (a.name === undefined ? [] : [{ name: show(a.name), maxSdk: a.maxSdkVersion }])),
    components: ["activity", "activity-alias", "service", "receiver"]
      .flatMap((tag) => all(`manifest/application/${tag}`))
      .map(({ attributes: a, children }) => ({
        name: show(a.name ?? "(no name)"),
        permission: a.permission ?? app.permission,
        exported: a.exported,
        hasIntentFilter: children.has("intent-filter"),
      })),
  };
}

function readElements(bytes: Buffer): Element[] {
  if (bytes.length < 8 || bytes.readUInt16LE(0) !== XML) throw Error("not an APK: AndroidManifest.xml is not binary XML");
  let text = (_index: number): string => {
    throw Error("broken manifest: no string pool");
  };
  let ids: number[] = [];
  const open: (Element | undefined)[] = [];
  const elements: Element[] = [];

  for (let at = bytes.readUInt16LE(2); at + 8 <= bytes.length; ) {
    const type = bytes.readUInt16LE(at);
    const header = bytes.readUInt16LE(at + 2);
    const size = bytes.readUInt32LE(at + 4);
    if (size < 8 || at + size > bytes.length) throw Error("broken manifest: bad chunk size");
    const chunk = bytes.subarray(at, at + size);
    if (type === STRING_POOL) text = readStrings(chunk);
    else if (type === RESOURCE_MAP) ids = Array.from({ length: (size - header) / 4 }, (_, i) => chunk.readUInt32LE(header + 4 * i));
    else if (type === START_ELEMENT) {
      let element: Element | undefined;
      if (open.length < DEEPEST) {
        const parent = open.at(-1);
        const tag = text(chunk.readUInt32LE(header + 4));
        parent?.children.add(tag);
        element = { path: parent ? `${parent.path}/${tag}` : tag, attributes: readAttributes(chunk, header, ids, text), children: new Set() };
        elements.push(element);
      }
      open.push(element);
    } else if (type === END_ELEMENT) open.pop();
    at += size;
  }
  return elements;
}

function readAttributes(chunk: Buffer, header: number, ids: number[], text: (index: number) => string) {
  const attributes: Record<string, Value> = {};
  const first = header + chunk.readUInt16LE(header + 8);
  const step = chunk.readUInt16LE(header + 10);
  const count = chunk.readUInt16LE(header + 12);
  if (count && (step < ATTRIBUTE_SIZE || first + count * step > chunk.length)) throw Error("broken manifest: bad attributes");
  for (let i = 0; i < count; i++) {
    const at = first + i * step;
    const index = chunk.readUInt32LE(at + 4);
    const name = ids[index] ? ATTRIBUTE[ids[index]] : PLAIN_ATTRIBUTES.find((a) => a === text(index));
    if (!name) continue;
    const type = chunk.readUInt8(at + 15);
    const data = chunk.readUInt32LE(at + 16);
    attributes[name] = type === TYPE_STRING ? text(data) : type === TYPE_REFERENCE ? { resource: `@0x${data.toString(16).padStart(8, "0")}` } : data;
  }
  return attributes;
}

function readStrings(chunk: Buffer): (index: number) => string {
  const header = chunk.readUInt16LE(2);
  const count = chunk.readUInt32LE(8);
  const utf8 = (chunk.readUInt32LE(16) & 0x100) !== 0;
  const start = chunk.readUInt32LE(20);
  const known = new Map<number, string>();
  let total = 0;

  return (index) => {
    const seen = known.get(index);
    if (seen !== undefined) return seen;
    if (index >= count) throw Error("broken manifest: missing string");
    let at = start + chunk.readUInt32LE(header + 4 * index);
    let length: number;
    if (utf8) {
      at += chunk.readUInt8(at) & 0x80 ? 2 : 1; // length in UTF-16 units, not needed
      length = chunk.readUInt8(at++);
      if (length & 0x80) length = ((length & 0x7f) << 8) | chunk.readUInt8(at++);
    } else {
      length = 2 * chunk.readUInt16LE(at);
      at += 2;
      if (length & 0x10000) {
        length = 2 * (((length & 0xfffe) << 15) | chunk.readUInt16LE(at));
        at += 2;
      }
    }
    // Strings that overlap would let a small file unpack into gigabytes.
    if (at + length > chunk.length || (total += length) > 4 * chunk.length) throw Error("broken manifest: bad string pool");
    const value = chunk.toString(utf8 ? "utf8" : "utf16le", at, at + length);
    known.set(index, value);
    return value;
  };
}
