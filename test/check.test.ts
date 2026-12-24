import assert from "node:assert/strict";
import { test } from "node:test";
import { check } from "../src/check.ts";
import { type File, type Key, makeKey, manifest, signApk, zip } from "./apk.ts";

const release = makeKey("Example");
const apk = (app: Parameters<typeof manifest>[0] = {}, { key = release as Key | null, scheme = "v2" as "v2" | "v3", files = [] as File[] } = {}) => {
  const unsigned = zip([{ name: "AndroidManifest.xml", data: manifest(app), compress: true }, ...files]);
  return key ? signApk(unsigned, key, scheme) : unsigned;
};
const ids = (bytes: Buffer, level?: string) => check(bytes).findings.filter((f) => !level || f.level === level).map((f) => f.id);

test("an ordinary signed release has no findings", () => {
  assert.deepEqual(check(apk({ permissions: ["INTERNET", "CAMERA"], services: ["BIND_JOB_SERVICE"] })).findings, []);
});

test("Google's four sensitive permissions each block", () => {
  for (const p of ["RECEIVE_SMS", "READ_SMS"]) assert.deepEqual(ids(apk({ permissions: [p] }), "block"), ["sensitive-permission"], p);
  for (const p of ["BIND_ACCESSIBILITY_SERVICE", "BIND_NOTIFICATION_LISTENER_SERVICE"]) assert.deepEqual(ids(apk({ services: [p] }), "block"), ["sensitive-permission"], p);
  assert.equal(ids(apk({ permissions: ["RECEIVE_SMS", "READ_SMS"], services: ["BIND_ACCESSIBILITY_SERVICE"] }), "block").length, 3);
});

test("asking for a bind permission is not the same as having the service", () => {
  assert.deepEqual(ids(apk({ permissions: ["BIND_ACCESSIBILITY_SERVICE"] })), []);
});

test("restricted settings warn, once, with every setting named", () => {
  const { findings } = check(apk({ permissions: ["SYSTEM_ALERT_WINDOW", "PACKAGE_USAGE_STATS", "SEND_SMS"], receivers: ["BIND_DEVICE_ADMIN"] }));
  assert.deepEqual(findings.map((f) => [f.level, f.id]), [["warn", "restricted-settings"]]);
  assert.match(findings[0]!.what, /display over other apps, usage access, SMS, device admin$/);
});

test("target API: refused below 24, warned about when three behind", () => {
  assert.match(check(apk({ target: 22, min: 21 })).findings.find((f) => f.id === "low-target")!.what, /Android 14 /);
  assert.match(check(apk({ target: 23, min: 21 })).findings.find((f) => f.id === "low-target")!.what, /Android 15 /);
  assert.deepEqual(ids(apk({ target: 24 })), ["old-target"]);
  assert.match(check(apk({ target: 34 })).findings[0]!.what, /on API 37 and newer/);
  assert.deepEqual(ids(apk({ target: 35 })), []);
});

test("testOnly blocks and debuggable warns", () => {
  assert.deepEqual(ids(apk({ application: { testOnly: true } })), ["test-only"]);
  assert.deepEqual(ids(apk({ application: { debuggable: true } })), ["debuggable"]);
});

test("the debug key warns", () => {
  assert.deepEqual(ids(apk({}, { key: makeKey("Android Debug") })), ["debug-key"]);
});

test("no signature blocks, and v1 alone blocks from API 30", () => {
  assert.deepEqual(ids(apk({}, { key: null })), ["unsigned"]);
  const v1 = ["META-INF/MANIFEST.MF", "META-INF/CERT.SF", "META-INF/CERT.RSA"].map((name) => ({ name, data: Buffer.from("x") }));
  assert.deepEqual(ids(apk({ target: 36 }, { key: null, files: v1 })), ["v1-only"]);
  assert.deepEqual(ids(apk({ target: 30 }, { key: null, files: v1 }), "block"), ["v1-only"]);
  assert.deepEqual(ids(apk({ target: 29 }, { key: null, files: v1 }), "block"), []);
  assert.deepEqual(check(apk({}, { files: v1 })).signature.schemes, ["v1", "v2"]);
});

test("resources.arsc has to be stored and aligned from API 30", () => {
  const table = (file: Partial<File>, target = 36) => ids(apk({ target }, { files: [{ name: "resources.arsc", data: Buffer.alloc(64), ...file }] }), "block");
  for (const pad of [0, 1, 2, 3]) assert.deepEqual(table({ compress: true, pad }), ["resources"], "compressed, aligned or not");
  assert.deepEqual(table({ compress: true }, 29), []);
  const data = Buffer.from("the resource table");
  for (const pad of [0, 1, 2, 3]) {
    const aligned = apk({}, { files: [{ name: "resources.arsc", data, pad }] }).indexOf(data) % 4 === 0;
    assert.deepEqual(table({ data, pad }), aligned ? [] : ["resources"]);
  }
});

const ec = makeKey("Example", "ec");
for (const scheme of ["v2", "v3"] as const)
  for (const [name, key] of Object.entries({ RSA: release, "RSA SHA-512": { ...release, id: 0x0104 }, "RSA-PSS": { ...release, id: 0x0101 }, "RSA-PSS SHA-512": { ...release, id: 0x0102 }, ECDSA: ec }))
    test(`${scheme} with ${name}: holds, and a change anywhere outside it breaks it`, () => {
      const good = apk({ min: 28 }, { key, scheme, files: [{ name: "big", data: Buffer.alloc(2_500_000, 7) }] });
      const { signature, findings } = check(good);
      assert.deepEqual(findings, []);
      assert.deepEqual(signature, { schemes: [scheme], certificates: [{ subject: "CN=Example", sha256: key.certificate.fingerprint256 }], unchecked: [] });

      for (const at of [10, 2_000_000, good.length - 22 - 20]) {
        const changed = Buffer.from(good); // a time stamp in the first header, a file, a name in the directory
        changed[at]! ^= 1;
        assert.match(check(changed).signature.problem!, /changed after it was signed/, String(at));
      }
    });

test("v3 has to name the same Android versions inside and outside its signed part", () => {
  const unsigned = zip([{ name: "AndroidManifest.xml", data: manifest({ min: 28 }) }]);
  assert.deepEqual(check(signApk(unsigned, release, "v3")).findings, []);
  assert.match(check(signApk(unsigned, release, "v3", 99)).signature.problem!, /other Android versions/);
});

test("a v1 signature that says a newer one was removed does not hold", () => {
  const list = (text: string) => ["META-INF/MANIFEST.MF", "META-INF/CERT.SF", "META-INF/CERT.RSA"].map((name) => ({ name, data: Buffer.from(text) }));
  const report = (text: string) => check(apk({ target: 29 }, { key: null, files: list(text) }));
  assert.match(report("Signature-Version: 1.0\r\nX-Android-APK-Signed: 2, 3\r\n").signature.problem!, /zipalign/);
  assert.match(report("X-Android-APK-Signed: 2\r\n").signature.problem!, /zipalign/);
  const plain = report("Signature-Version: 1.0\r\n");
  assert.equal(plain.signature.problem, undefined);
  assert.match(plain.unchecked.join(), /v1 signature/);
});

test("a signature that older phones in the app's range cannot read warns", () => {
  assert.deepEqual(ids(apk({ min: 23 })), ["old-phones"]);
  assert.deepEqual(ids(apk({ min: 24 })), []);
  assert.deepEqual(ids(apk({ min: 27 }, { scheme: "v3" })), ["old-phones"]);
  assert.deepEqual(ids(apk({ min: 28 }, { scheme: "v3" })), []);
});

test("a part of a split app blocks", () => {
  for (const [name, value] of [["split", "config.arm64_v8a"], ["isSplitRequired", true], ["requiredSplitTypes", "base__abi"]] as const) assert.deepEqual(ids(apk({ root: { [name]: value } })), ["split"], name);
  assert.deepEqual(ids(apk({ root: { isSplitRequired: false } })), []);
});

test("an intent filter needs android:exported from API 31", () => {
  const app = (tag: string, attributes = {}, target = 31) => ids(apk({ target, inApplication: [{ tag, attributes: { name: "C", ...attributes }, children: [{ tag: "intent-filter" }] }] }), "block");
  for (const tag of ["activity", "activity-alias", "service", "receiver"]) assert.deepEqual(app(tag), ["exported"], tag);
  assert.deepEqual(app("activity", { exported: false }), []);
  assert.deepEqual(app("activity", {}, 30), []);
  assert.deepEqual(ids(apk({ inApplication: [{ tag: "service", attributes: { name: "C" } }] })), []);
});

test("a permission that ends before Android 13 needs no restricted setting there", () => {
  const until = (maxSdkVersion: number) => ids(apk({ inManifest: [{ tag: "uses-permission", attributes: { name: "android.permission.SYSTEM_ALERT_WINDOW", maxSdkVersion } }] }));
  assert.deepEqual(until(32), []);
  assert.deepEqual(until(33), ["restricted-settings"]);
});

test("values kept in resources are listed as not checked", () => {
  const { unchecked, findings } = check(apk({ application: { debuggable: { ref: 0x7f010001 } }, inApplication: [{ tag: "service", attributes: { name: "S", permission: { ref: 0x7f010002 } } }] }));
  assert.deepEqual(findings, []);
  assert.match(unchecked.join("\n"), /debuggable is @0x7f010001[^]*permission of S is @0x7f010002/);
});

test("a signature from another key does not hold", () => {
  const other = makeKey("Other");
  assert.match(check(apk({}, { key: { ...release, key: other.key } })).signature.problem!, /belongs to another key/);
});

test("an fs-verity signature is reported as not checked, and an unknown one as refused", () => {
  const { unchecked, findings } = check(apk({}, { key: { ...release, id: 0x0421 } }));
  assert.deepEqual(findings, []);
  assert.match(unchecked.join(), /fs-verity/);
  assert.match(check(apk({}, { key: { ...release, id: 0x9999 } })).signature.problem!, /no algorithm Android knows/);
});

test("a damaged signature does not hold", () => {
  const bytes = apk();
  const at = bytes.indexOf("APK Sig Block 42") - 8 - 294 - 40; // inside the RSA signature, before the 294-byte public key
  bytes[at]! ^= 1;
  assert.match(check(bytes).signature.problem!, /does not match its key/);
});

test("files that are not APKs are refused", () => {
  assert.throws(() => check(Buffer.from("hello")), /not a zip file/);
  assert.throws(() => check(zip([{ name: "a.txt", data: Buffer.from("a") }])), /no AndroidManifest.xml/);
  const entry = { name: "AndroidManifest.xml", data: manifest() };
  assert.throws(() => check(zip([entry, entry])), /in it twice/);
  const good = zip([entry]);
  const gap = Buffer.concat([good.subarray(0, -22), Buffer.alloc(4), good.subarray(-22)]);
  assert.throws(() => check(gap), /central directory does not end/);
  const short = Buffer.from(good);
  const directory = short.readUInt32LE(short.length - 6);
  short.writeUInt32LE(1, directory + 24);
  assert.throws(() => check(short), /wrong length/);
});
