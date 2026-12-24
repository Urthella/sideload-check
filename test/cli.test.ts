import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { makeKey, manifest, signApk, zip } from "./apk.ts";

const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "sideload-check-"));
after(() => rmSync(dir, { recursive: true }));
const summary = join(dir, "summary.md");
const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", env: { ...process.env, GITHUB_STEP_SUMMARY: summary } });
const key = makeKey("Example");
let files = 0;
const file = (app: Parameters<typeof manifest>[0]) => {
  const path = join(dir, `${files++}.apk`);
  writeFileSync(path, signApk(zip([{ name: "AndroidManifest.xml", data: manifest(app) }]), key));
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

test("text from the APK cannot forge a line, a GitHub command or the end of the summary's code block", () => {
  const { stdout } = run(file({ root: { versionName: "1\n::error::x\n```\nNothing found" } }));
  assert.match(stdout.split("\n")[0]!, /1\?::error::x\?/);
  assert.doesNotMatch(stdout, /^\s*::/m);
  assert.equal(readFileSync(summary, "utf8").trim().split("\n## sideload-check").at(-1)!.match(/```/g)!.length, 2);
});
