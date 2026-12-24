import { readManifest, type Manifest } from "./manifest.ts";
import { readSignature, type Signature } from "./signature.ts";
import { readZip, unpack, type Zip } from "./zip.ts";

/** block: people cannot install it. warn: they can, but see a warning or hit a wall later. */
export type Finding = { level: "block" | "warn"; id: string; what: string; fix: string; source: string };
export type Report = { manifest: Manifest; signature: Signature; findings: Finding[] };

const NEWEST_API = 37; // Android 17. shortcut: raise it with each Android release

const PLAY_PROTECT = "https://developers.google.com/android/play-protect/warning-dev-guidance";
const RESTRICTED = "https://support.google.com/android/answer/12623953";
const ANDROID = (version: number, page: string) => `https://developer.android.com/about/versions/${version}/${page}`;

const P = "android.permission.";
const SMS = ["RECEIVE_SMS", "READ_SMS"];
const BINDINGS: Record<string, string> = {
  BIND_ACCESSIBILITY_SERVICE: "accessibility service",
  BIND_NOTIFICATION_LISTENER_SERVICE: "notification listener",
};
// What Android calls protected settings, as far as a manifest shows them:
// https://android.googlesource.com/platform/packages/modules/Permission/+/refs/heads/main/service/java/com/android/ecm/EnhancedConfirmationService.java
const RESTRICTED_PERMISSIONS: Record<string, string> = {
  RECEIVE_SMS: "SMS", READ_SMS: "SMS", SEND_SMS: "SMS", RECEIVE_MMS: "SMS", RECEIVE_WAP_PUSH: "SMS", READ_CELL_BROADCASTS: "SMS",
  SYSTEM_ALERT_WINDOW: "display over other apps", PACKAGE_USAGE_STATS: "usage access",
};
const RESTRICTED_BINDINGS: Record<string, string> = { ...BINDINGS, BIND_DEVICE_ADMIN: "device admin" };

export function check(apk: Buffer): Report {
  const zip = readZip(apk);
  const entry = zip.entries.get("AndroidManifest.xml");
  if (!entry) throw Error("not an APK: there is no AndroidManifest.xml in it. For an .aab, .apks or .xapk, check the APK inside");
  const manifest = readManifest(unpack(zip, entry));
  const signature = readSignature(zip);
  return { manifest, signature, findings: [...playProtect(manifest), ...installer(manifest, signature, zip), ...afterInstall(manifest, signature)] };
}

function playProtect(manifest: Manifest): Finding[] {
  const declared = [
    ...SMS.filter((p) => manifest.permissions.includes(P + p)),
    ...bound(manifest, BINDINGS).map(({ label, name }) => `${label} ${name}`),
  ];
  const findings: Finding[] = declared.map((what) => ({
    level: "block",
    id: "sensitive-permission",
    what: `Play Protect blocks an APK that declares this when it comes from a browser, a messaging app or a file manager (in the countries where Google has turned that on): ${what}`,
    fix: "Remove it if you can. If the app needs it, appeal to Play Protect, or point people to a store or adb",
    source: PLAY_PROTECT,
  }));
  const target = manifest.targetSdk;
  if (typeof target === "number" && target + 3 <= NEWEST_API)
    findings.push({
      level: "warn",
      id: "old-target",
      what: `Play Protect says "built for an older version of Android" on API ${target + 3} and newer, because the app targets API ${target}`,
      fix: `Target API ${NEWEST_API - 2} or newer`,
      source: PLAY_PROTECT,
    });
  return findings;
}

function installer(manifest: Manifest, { schemes, problem }: Signature, zip: Zip): Finding[] {
  const findings: Finding[] = [];
  const block = (id: string, what: string, fix: string, source: string) => findings.push({ level: "block", id, what, fix, source });
  const target = manifest.targetSdk;
  const targets = (api: number) => typeof target === "number" && target >= api;

  if (problem) block("bad-signature", `Android refuses the signature: ${problem}`, "Sign the finished file again, and do not change it afterwards", "https://source.android.com/docs/security/features/apksigning/v2");
  else if (!schemes.length) block("unsigned", "Android does not install an APK without a signature", "Sign it with apksigner", "https://developer.android.com/tools/apksigner");
  else if (schemes.length === 1 && schemes[0] === "v1" && targets(30))
    block("v1-only", "Android 11 and newer refuse an app that targets API 30 or newer and only has the old v1 signature", "Sign it with apksigner, which adds v2", ANDROID(11, "behavior-changes-11"));

  if (typeof target === "number" && target < 24)
    block("low-target", `Android ${target < 23 ? 14 : 15} and newer refuse an app that targets API ${target}`, "Target API 24 or newer", ANDROID(target < 23 ? 14 : 15, "behavior-changes-all"));
  if (manifest.testOnly === true)
    block("test-only", "The manifest says testOnly, so only adb install -t can install it", "Build it from the command line or with Build > Build APK, not with Android Studio's Run", "https://developer.android.com/guide/topics/manifest/application-element#testOnly");

  const table = zip.entries.get("resources.arsc");
  if (table && targets(30) && (table.compressed || table.start % 4))
    block("resources", `Android 11 and newer refuse an app that targets API 30 or newer when resources.arsc is ${table.compressed ? "compressed" : "not aligned to 4 bytes"}`, "Store resources.arsc uncompressed and run zipalign before signing", ANDROID(11, "behavior-changes-11"));
  return findings;
}

function afterInstall(manifest: Manifest, { certificates }: Signature): Finding[] {
  const findings: Finding[] = [];
  const settings = new Set([
    ...manifest.permissions.map((p) => (p.startsWith(P) ? RESTRICTED_PERMISSIONS[p.slice(P.length)] : undefined)),
    ...bound(manifest, RESTRICTED_BINDINGS).map((b) => b.label),
  ]);
  settings.delete(undefined);
  if (settings.size)
    findings.push({
      level: "warn",
      id: "restricted-settings",
      what: `On Android 13 and newer (15 and newer for some of them) people must first choose "Allow restricted settings" in the app's info page to turn on: ${[...settings].join(", ")}`,
      fix: "Explain that step in your install instructions",
      source: RESTRICTED,
    });
  if (certificates.some((c) => c.subject.includes("CN=Android Debug")))
    findings.push({ level: "warn", id: "debug-key", what: "It is signed with a debug key. A build from another computer has another key, and cannot update it", fix: "Sign releases with your own key, and back that key up", source: "https://developer.android.com/studio/publish/app-signing#debug-mode" });
  if (manifest.debuggable === true)
    findings.push({ level: "warn", id: "debuggable", what: "It is a debuggable build: anyone with adb access to the phone can read the app's data", fix: "Release the release build", source: "https://developer.android.com/privacy-and-security/risks/android-debuggable" });
  return findings;
}

function bound(manifest: Manifest, labels: Record<string, string>) {
  return manifest.components.flatMap(({ name, permission }) => {
    const label = typeof permission === "string" && permission.startsWith(P) ? labels[permission.slice(P.length)] : undefined;
    return label ? [{ label, name }] : [];
  });
}
