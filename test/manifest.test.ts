import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { readManifest } from "../src/manifest.ts";
import { manifest, xml } from "./apk.ts";

test("reads a manifest that Android's own build tools wrote", () => {
  const m = readManifest(readFileSync(new URL("fixtures/sidemix-0.1.0.AndroidManifest.xml", import.meta.url)));
  assert.equal(m.package, "io.github.urthella.sidemix");
  assert.equal(m.versionName, "0.1.0");
  assert.deepEqual([m.versionCode, m.minSdk, m.targetSdk], [1, 33, 36]);
  assert.deepEqual([m.debuggable, m.testOnly], [false, false]);
  assert.deepEqual(m.permissions, ["moe.shizuku.manager.permission.API_V23"]);
  assert.deepEqual(m.components, [{ name: "io.github.urthella.sidemix.VolumeButtonService", permission: "android.permission.BIND_ACCESSIBILITY_SERVICE" }]);
});

for (const options of [{}, { utf8: true }, { blankNames: true }])
  test(`reads the same values with ${JSON.stringify(options)}`, () => {
    const m = readManifest(manifest({ target: 34, permissions: ["READ_SMS"], services: ["BIND_JOB_SERVICE"], application: { debuggable: true, testOnly: true } }, options));
    assert.deepEqual([m.package, m.targetSdk, m.debuggable, m.testOnly], ["org.example.app", 34, true, true]);
    assert.deepEqual(m.permissions, ["android.permission.READ_SMS"]);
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

test("uses-permission-sdk-23 counts, and a repeated permission counts once", () => {
  const ask = (tag: string) => ({ tag, attributes: { name: "android.permission.READ_SMS" } });
  const read = (...tags: string[]) => readManifest(xml({ tag: "manifest", attributes: { package: "a.b" }, children: tags.map(ask) })).permissions;
  assert.deepEqual(read("uses-permission-sdk-23"), ["android.permission.READ_SMS"]);
  assert.deepEqual(read("uses-permission", "uses-permission-sdk-23"), ["android.permission.READ_SMS"]);
});

test("a permission outside its place does not count", () => {
  const m = readManifest(xml({ tag: "manifest", attributes: { package: "a.b" }, children: [{ tag: "queries", children: [{ tag: "uses-permission", attributes: { name: "android.permission.READ_SMS" } }] }] }));
  assert.deepEqual(m.permissions, []);
});

test("broken manifests are refused", () => {
  assert.throws(() => readManifest(Buffer.from("<manifest/>")), /not binary XML/);
  assert.throws(() => readManifest(manifest().subarray(0, 200)), /broken manifest/);
});
