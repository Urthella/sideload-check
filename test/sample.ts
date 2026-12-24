// Writes a signed sample APK, for trying the command line and the action: node test/sample.ts out.apk [PERMISSION...]
import { writeFileSync } from "node:fs";
import { makeKey, manifest, signApk, zip } from "./apk.ts";

const [path, ...permissions] = process.argv.slice(2);
writeFileSync(path!, signApk(zip([{ name: "AndroidManifest.xml", data: manifest({ permissions }), compress: true }]), makeKey("Sample")));
