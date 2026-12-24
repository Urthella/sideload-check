import { appendFileSync, readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { check, type Report } from "./check.ts";
import { show } from "./manifest.ts";

const USAGE = "usage: node src/cli.ts [--json] app.apk";

function describe(file: string, { manifest: m, signature: s, findings, unchecked }: Report): string {
  const blocks = findings.filter((f) => f.level === "block").length;
  const lines = [
    `${file}: ${m.package} ${show(m.versionName)} (${show(m.versionCode)}), targets API ${show(m.targetSdk)}`,
    s.schemes.length ? `Signed with ${s.schemes.join(", ")}` : "Not signed",
    ...s.certificates.flatMap((c) => [`  Signer: ${c.subject}`, `  SHA-256: ${c.sha256}`]),
    "",
    blocks ? `People who download it will probably not be able to install it: ${blocks} ${blocks === 1 ? "reason" : "reasons"}.` : "Nothing found that stops people who download it from installing it.",
    ...findings.flatMap((f) => ["", `${f.level === "block" ? "BLOCKED" : "WARNING"}  ${f.what}`, `  Fix: ${f.fix}`, `  Source: ${f.source}`]),
    ...unchecked.flatMap((what) => ["", `NOT CHECKED  ${what}`]),
  ];
  // The names come from the APK: a line break in one could forge a result, or a command to GitHub Actions.
  return lines.map((line) => line.replace(/[\p{C}\u2028\u2029]/gu, "?")).join("\n");
}

try {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: { json: { type: "boolean" } } });
  const file = positionals[0];
  if (!file || positionals.length > 1) throw Error(USAGE);
  const report = check(readFileSync(file));
  if (values.json) console.log(JSON.stringify(report, null, 2));
  else {
    const text = describe(file, report);
    console.log(text);
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `## sideload-check\n\n\`\`\`\n${text.replaceAll("`", "'")}\n\`\`\`\n`);
  }
  process.exitCode = report.findings.some((f) => f.level === "block") ? 1 : 0;
} catch (e) {
  console.error(`sideload-check: ${(e as Error).message}`);
  process.exitCode = 2;
}
