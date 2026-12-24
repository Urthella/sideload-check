import { appendFileSync, readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { check, type Report } from "./check.ts";

const USAGE = "usage: node src/cli.ts [--json] app.apk";
const show = (value: unknown) => (typeof value === "object" && value ? (value as { resource: string }).resource : String(value));

function text(file: string, { manifest: m, signature: s, findings }: Report): string {
  const blocks = findings.filter((f) => f.level === "block").length;
  const lines = [
    `${file}: ${m.package} ${show(m.versionName)} (${m.versionCode}), targets API ${show(m.targetSdk)}`,
    s.schemes.length ? `Signed with ${s.schemes.join(", ")}` : "Not signed",
    ...s.certificates.map((c) => `  ${c.subject}\n  SHA-256 ${c.sha256}`),
    "",
    blocks ? `People who download it will probably not be able to install it: ${blocks} ${blocks === 1 ? "reason" : "reasons"}.` : "Nothing found that stops people who download it from installing it.",
  ];
  for (const f of findings) lines.push("", `${f.level === "block" ? "BLOCKED" : "WARNING"}  ${f.what}`, `  Fix: ${f.fix}`, `  Source: ${f.source}`);
  const unread = Object.entries({ targetSdkVersion: m.targetSdk, testOnly: m.testOnly, debuggable: m.debuggable }).filter(([, v]) => typeof v === "object" || typeof v === "string");
  for (const [name, value] of unread) lines.push("", `NOT CHECKED  ${name} is ${show(value)}, which this tool cannot look up`);
  if (s.unread.length) lines.push("", `NOT CHECKED  the ${s.unread.join(", ")} signature uses an algorithm this tool does not know`);
  return lines.join("\n");
}

try {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: { json: { type: "boolean" } } });
  const file = positionals[0];
  if (!file || positionals.length > 1) throw Error(USAGE);
  const report = check(readFileSync(file));
  if (values.json) console.log(JSON.stringify(report, null, 2));
  else {
    const out = text(file, report);
    console.log(out);
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `## sideload-check\n\n\`\`\`\n${out}\n\`\`\`\n`);
  }
  process.exitCode = report.findings.some((f) => f.level === "block") ? 1 : 0;
} catch (e) {
  console.error(`sideload-check: ${(e as Error).message}`);
  process.exitCode = 2;
}
