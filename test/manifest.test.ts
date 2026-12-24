import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { readManifest } from "../src/manifest.ts";
import { manifest, type Node, xml } from "./apk.ts";

test("reads a manifest that Android's own build tools wrote", () => {
  const m = readManifest(readFileSync(new URL("fixtures/sidemix-0.1.0.AndroidManifest.xml", import.meta.url)));
  assert.equal(m.package, "io.github.urthella.sidemix");
  assert.equal(m.versionName, "0.1.0");
  assert.deepEqual([m.versionCode, m.minSdk, m.targetSdk], [1, 33, 36]);
  assert.deepEqual([m.debuggable, m.testOnly, m.split], [0, 0, false]);
  assert.deepEqual(m.permissions.map((p) => p.name), ["moe.shizuku.manager.permission.API_V23"]);
  const service = m.components.find((c) => c.name === "io.github.urthella.sidemix.VolumeButtonService")!;
  assert.equal(service.permission, "android.permission.BIND_ACCESSIBILITY_SERVICE");
  assert.equal(service.hasIntentFilter, true);
  assert.notEqual(service.exported, undefined);
});

for (const options of [{}, { utf8: true }, { blankNames: true }])
  test(`reads the same values with ${JSON.stringify(options)}`, () => {
    const m = readManifest(manifest({ target: 34, permissions: ["READ_SMS"], services: ["BIND_JOB_SERVICE"], application: { debuggable: true, testOnly: true } }, options));
    assert.deepEqual([m.package, m.targetSdk], ["org.example.app", 34]);
    assert.ok(m.debuggable && m.testOnly);
    assert.deepEqual(m.permissions.map((p) => p.name), ["android.permission.READ_SMS"]);
    assert.equal(m.components.length, 1);
  });

test("the target falls back to minSdk, and minSdk to 1, as on Android", () => {
  const sdk = (attributes: Record<string, number>) => readManifest(xml({ tag: "manifest", attributes: { package: "a.b" }, children: [{ tag: "uses-sdk", attributes }] }));
  assert.equal(sdk({ minSdkVersion: 26 }).targetSdk, 26);
  assert.equal(sdk({}).targetSdk, 1);
});

test("a value kept in resources is reported as such, not guessed", () => {
  assert.deepEqual(readManifest(manifest({ application: { debuggable: { ref: 0x7f010002 } } })).debuggable, { resource: "@0x7f010002" });
});

test("uses-permission-sdk-23 counts", () => {
  const m = readManifest(manifest({ inManifest: [{ tag: "uses-permission-sdk-23", attributes: { name: "android.permission.READ_SMS", maxSdkVersion: 30 } }] }));
  assert.deepEqual(m.permissions, [{ name: "android.permission.READ_SMS", maxSdk: 30 }]);
});

test("the value counts, not the text it was written as", () => {
  assert.equal(readManifest(manifest({ target: { raw: "36", value: 22 } })).targetSdk, 22);
});

test("a component without a permission has the application's", () => {
  const { components } = readManifest(manifest({ application: { permission: "a.b.P" }, inApplication: [{ tag: "service", attributes: { name: "S" } }] }));
  assert.equal(components[0]!.permission, "a.b.P");
});

test("a permission outside its place does not count", () => {
  const m = readManifest(xml({ tag: "manifest", attributes: { package: "a.b" }, children: [{ tag: "queries", children: [{ tag: "uses-permission", attributes: { name: "android.permission.READ_SMS" } }] }] }));
  assert.deepEqual(m.permissions, []);
});

test("broken manifests are refused", () => {
  assert.throws(() => readManifest(Buffer.from("<manifest/>")), /not binary XML/);
  assert.throws(() => readManifest(manifest().subarray(0, 200)), /broken manifest/);
  assert.throws(() => readManifest(xml({ tag: "manifest" })), /no package name/);
});

test("a manifest built to use up memory or time is refused or read quickly", () => {
  let nested: Node = { tag: "a".repeat(100) };
  for (let i = 0; i < 2000; i++) nested = { tag: "a".repeat(100), children: [nested] };
  assert.equal(readManifest(manifest({ inManifest: [nested] })).package, "org.example.app");

  // Each attribute takes no room, so one could claim 65,535 of them in every element.
  const crowded = manifest();
  const element = crowded.indexOf(Buffer.from([0x02, 0x01, 0x10, 0x00]));
  crowded.writeUInt16LE(0, element + 26);
  crowded.writeUInt16LE(0xffff, element + 28);
  assert.throws(() => readManifest(crowded), /bad attributes/);

  // Fifty names that all point at the one long string.
  const tags = [...Array.from({ length: 50 }, (_, i) => `tag${i}`), "z".repeat(10_000)];
  const overlapping = manifest({ inManifest: tags.map((tag) => ({ tag })) });
  const offset = (i: number) => 8 + 28 + 4 * i; // the pool starts after the 8-byte file header
  const all = Array.from({ length: overlapping.readUInt32LE(8 + 8) }, (_, i) => overlapping.readUInt32LE(offset(i)));
  const long = all.findIndex((at, i) => (all[i + 1] ?? 0) - at > 10_000);
  for (let i = long - 50; i < long; i++) overlapping.writeUInt32LE(all[long]!, offset(i));
  assert.throws(() => readManifest(overlapping), /bad string pool/);
});
