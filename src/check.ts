import { readManifest, show, type Component, type Manifest, type Value } from "./manifest.ts";
import { readSignature, type Signature } from "./signature.ts";
import { readZip, unpack, type Zip } from "./zip.ts";

/** block: people cannot install it. warn: they can, but see a warning or hit a wall later. */
export type Finding = { level: "block" | "warn"; id: string; what: string; fix: string; source: string };
export type Report = {
  manifest: Manifest;
  signature: Signature;
  findings: Finding[];
  /** What the file says in a way this tool cannot judge. */
  unchecked: string[];
};

const NEWEST_API = 37; // shortcut: Android 17 written by hand; raise it with each Android release

const PLAY_PROTECT = "https://developers.google.com/android/play-protect/warning-dev-guidance";
const RESTRICTED = "https://support.google.com/android/answer/12623953";
const SIGNING = "https://source.android.com/docs/security/features/apksigning/v2";
const ANDROID = (version: number, page: string) => `https://developer.android.com/about/versions/${version}/${page}`;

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
  if (!entry) throw Error("not an APK: there is no AndroidManifest.xml in it. For an .aab, .apks or .xapk, check the universal APK made from it");
  const manifest = readManifest(unpack(zip, entry));
  const signature = readSignature(zip);
  return {
    manifest,
    signature,
    findings: [...playProtect(manifest), ...signing(manifest, signature), ...packaging(manifest, zip), ...afterInstall(manifest, signature)],
    unchecked: [...signature.unchecked, ...unreadable(manifest)],
  };
}

function playProtect({ permissions, components, targetSdk }: Manifest): Finding[] {
  const declared = [
    ...SMS.filter((p) => permissions.some(({ name }) => bare(name) === p)),
    ...bound(components, BINDINGS).map(({ label, name }) => `${label} ${name}`),
  ];
  const findings: Finding[] = declared.map((what) => ({
    level: "block",
    id: "sensitive-permission",
    what: `Play Protect blocks an APK that declares this when it comes from a browser, a messaging app or a file manager (in the countries where Google has turned that on): ${what}`,
    fix: "Remove it if you can. If the app needs it, appeal to Play Protect, or point people to a store or adb",
    source: PLAY_PROTECT,
  }));
  if (below(targetSdk, NEWEST_API - 2))
    findings.push({
      level: "warn",
      id: "old-target",
      what: `Play Protect says "built for an older version of Android" on API ${Number(targetSdk) + 3} and newer, because the app targets API ${targetSdk}`,
      fix: `Target API ${NEWEST_API - 2} or newer`,
      source: PLAY_PROTECT,
    });
  return findings;
}

function signing({ minSdk, targetSdk }: Manifest, { schemes, problem }: Signature): Finding[] {
  if (problem)
    return [{ level: "block", id: "bad-signature", what: `Android refuses the signature: ${problem}`, fix: "Sign the finished file again with apksigner, and do not change it afterwards", source: SIGNING }];
  if (!schemes.length)
    return [{ level: "block", id: "unsigned", what: "Android does not install an APK without a signature", fix: "Sign it with apksigner", source: "https://developer.android.com/tools/apksigner" }];

  if (schemes.includes("v1"))
    return schemes.length > 1 || !from(targetSdk, 30)
      ? []
      : [{ level: "block", id: "v1-only", what: "Android 11 and newer refuse an app that targets API 30 or newer and only has the old v1 signature", fix: "Sign it with apksigner, which adds v2", source: ANDROID(11, "behavior-changes-11") }];
  const unread = below(minSdk, 24) ? ["Android 6 and older only read", "v1"] : below(minSdk, 28) && !schemes.includes("v2") ? ["Android 8 and older do not read v3, and need", "v2"] : undefined;
  return unread
    ? [{ level: "warn", id: "old-phones", what: `${unread[0]} a ${unread[1]} signature. This APK has none, though it says it supports API ${minSdk}`, fix: `Sign it with apksigner, which adds ${unread[1]} when minSdkVersion needs it, or raise minSdkVersion`, source: SIGNING }]
    : [];
}

function packaging({ targetSdk, testOnly, split, components }: Manifest, zip: Zip): Finding[] {
  const findings: Finding[] = [];
  const block = (id: string, what: string, fix: string, source: string) => findings.push({ level: "block", id, what, fix, source });

  if (below(targetSdk, 24)) {
    const android = below(targetSdk, 23) ? 14 : 15;
    block("low-target", `Android ${android} and newer refuse an app that targets API ${targetSdk}`, "Target API 24 or newer", ANDROID(android, "behavior-changes-all"));
  }
  if (from(testOnly, 1))
    block("test-only", "The manifest says testOnly, so only adb install -t can install it", "Build it from the command line or with Build > Build APK, not with Android Studio's Run", "https://developer.android.com/guide/topics/manifest/application-element#testOnly");
  if (split)
    block("split", "This is one part of a split app, and does not install without the other parts", "Release a universal APK (bundletool build-apks --mode=universal)", "https://developer.android.com/tools/bundletool");

  if (from(targetSdk, 31))
    for (const c of components.filter((c) => c.hasIntentFilter && c.exported === undefined))
      block("exported", `Android 12 and newer refuse an app that targets API 31 or newer when a component with an intent filter does not say android:exported: ${c.name}`, "Add android:exported to it", ANDROID(12, "behavior-changes-12"));

  const table = zip.entries.get("resources.arsc");
  if (table && from(targetSdk, 30) && (table.compressed || table.start % 4))
    block("resources", `Android 11 and newer refuse an app that targets API 30 or newer when resources.arsc is ${table.compressed ? "compressed" : "not aligned to 4 bytes"}`, "Store resources.arsc uncompressed and run zipalign before signing", ANDROID(11, "behavior-changes-11"));
  return findings;
}

function afterInstall({ permissions, components, debuggable }: Manifest, { certificates }: Signature): Finding[] {
  const findings: Finding[] = [];
  const settings = new Set([
    ...permissions.filter((p) => p.maxSdk === undefined || !below(p.maxSdk, 33)).flatMap((p) => RESTRICTED_PERMISSIONS[bare(p.name) ?? ""] ?? []),
    ...bound(components, RESTRICTED_BINDINGS).map((b) => b.label),
  ]);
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
  if (from(debuggable, 1))
    findings.push({ level: "warn", id: "debuggable", what: "It is a debuggable build: anyone with adb access to the phone can read the app's data", fix: "Release the release build", source: "https://developer.android.com/privacy-and-security/risks/android-debuggable" });
  return findings;
}

function unreadable({ minSdk, targetSdk, testOnly, debuggable, components }: Manifest): string[] {
  const values = { minSdkVersion: minSdk, targetSdkVersion: targetSdk, testOnly, debuggable };
  return [
    ...Object.entries(values).flatMap(([name, value]) => (typeof value === "number" ? [] : `${name} is ${show(value)}, which this tool cannot judge`)),
    ...components.flatMap(({ name, permission }) => (typeof permission === "object" ? `the permission of ${name} is ${show(permission)}, which this tool cannot look up` : [])),
  ];
}

const below = (value: Value, limit: number) => typeof value === "number" && value < limit;
const from = (value: Value, limit: number) => typeof value === "number" && value >= limit;
const bare = (permission: Value) => (typeof permission === "string" ? /^android\.permission\.(\w+)$/.exec(permission)?.[1] : undefined);

const bound = (components: Component[], labels: Record<string, string>) =>
  components.flatMap(({ name, permission }) => {
    const label = labels[bare(permission ?? "") ?? ""];
    return label ? [{ label, name }] : [];
  });
