import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { makeKey, manifest, signApk, zip } from "./apk.ts";

const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", env: { ...process.env, GITHUB_STEP_SUMMARY: "" } });
const file = (app: Parameters<typeof manifest>[0]) => {
  const path = join(mkdtempSync(join(tmpdir(), "sideload-check-")), "app.apk");
  writeFileSync(path, signApk(zip([{ name: "AndroidManifest.xml", data: manifest(app) }]), makeKey("Example")));
  return path;
};

test("exit 0 when nothing blocks, 1 when something does, 2 when it cannot tell", () => {
  const fine = run(file({}));
  assert.equal(fine.status, 0);
  assert.match(fine.stdout, /Nothing found that stops people/);
  const blocked = run(file({ permissions: ["READ_SMS"] }));
  assert.equal(blocked.status, 1);
  assert.match(blocked.stdout, /1 reason\.[^]*BLOCKED[^]*READ_SMS/);
  for (const args of [[], ["missing.apk"], [cli], ["a", "b"], ["--nope", "a"]]) assert.equal(run(...args).status, 2, args.join(" "));
});

test("a warning alone does not fail", () => {
  assert.equal(run(file({ permissions: ["SYSTEM_ALERT_WINDOW"] })).status, 0);
});

test("--json prints the whole report", () => {
  const report = JSON.parse(run("--json", file({ permissions: ["READ_SMS"] })).stdout);
  assert.equal(report.manifest.package, "org.example.app");
  assert.equal(report.findings[0].id, "sensitive-permission");
});

test("a preview target is named as not checked", () => {
  assert.match(run(file({ target: "Baklava" })).stdout, /NOT CHECKED {2}targetSdkVersion is Baklava/);
});
