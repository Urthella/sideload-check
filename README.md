# sideload-check

Tells you, before you release an APK, whether Play Protect or Android will stop people who download it from
installing it.

An app that installs fine over adb can still be refused on a user's phone. Play Protect blocks an APK from a
browser, a messaging app or a file manager when it declares one of four sensitive permissions, and Android
itself refuses a few kinds of package. You usually find out from the first person who tries.

```
$ node src/cli.ts sidemix-0.1.0.apk
sidemix-0.1.0.apk: io.github.urthella.sidemix 0.1.0 (1), targets API 36
Signed with v2
  CN=sidemix
  SHA-256 F9:17:70:2B:BD:CC:8C:D0:95:62:F4:F2:E5:17:EF:3D:6F:98:FA:A8:E0:99:55:0C:67:35:99:0C:6A:06:EB:48

People who download it will probably not be able to install it: 1 reason.

BLOCKED  Play Protect blocks an APK that declares this when it comes from a browser, a messaging app or a file manager (in the countries where Google has turned that on): accessibility service io.github.urthella.sidemix.VolumeButtonService
  Fix: Remove it if you can. If the app needs it, appeal to Play Protect, or point people to a store or adb
  Source: https://developers.google.com/android/play-protect/warning-dev-guidance

WARNING  On Android 13 and newer (15 and newer for some of them) people must first choose "Allow restricted settings" in the app's info page to turn on: accessibility service
  Fix: Explain that step in your install instructions
  Source: https://support.google.com/android/answer/12623953
```

That is my own app, and this is what happened to it: it worked over adb, and Play Protect blocked it on the
same phone when it was opened from Downloads. This tool is what I wanted to have run first.

## Use it

With Node 24 or later. There is nothing to install: no dependencies, no Android SDK, no Java.

```
node src/cli.ts app.apk
node src/cli.ts --json app.apk
```

Exit codes: 0 nothing blocks (there may be warnings), 1 something blocks, 2 the file could not be read as an APK.

As a GitHub Action, after the step that signs the APK:

```yaml
- uses: Urthella/sideload-check@main
  with:
    apk: app/build/outputs/apk/release/app-release.apk
```

The job fails when something blocks, and the report is added to the job summary. If your app needs one of the
four permissions, add `continue-on-error: true` to the step to keep the report without failing the release.
The action installs Node 24 with `actions/setup-node`, which stays on the PATH for the rest of the job.

The APK never leaves your computer, and the tool makes no network requests.

## What it checks

| Finding | Level | Rule |
|---|---|---|
| `RECEIVE_SMS`, `READ_SMS`, an accessibility service or a notification listener | blocked | [Play Protect](https://developers.google.com/android/play-protect/warning-dev-guidance) |
| no signature, or one that does not hold | blocked | [APK signing](https://source.android.com/docs/security/features/apksigning/v2) |
| only a v1 signature, targeting API 30 or newer | blocked on Android 11+ | [Android 11](https://developer.android.com/about/versions/11/behavior-changes-11) |
| compressed or unaligned `resources.arsc`, targeting API 30 or newer | blocked on Android 11+ | [Android 11](https://developer.android.com/about/versions/11/behavior-changes-11) |
| target below API 23, or below 24 | blocked on Android 14+, or 15+ | [14](https://developer.android.com/about/versions/14/behavior-changes-all), [15](https://developer.android.com/about/versions/15/behavior-changes-all) |
| `testOnly` | blocked, except `adb install -t` | [manifest](https://developer.android.com/guide/topics/manifest/application-element#testOnly) |
| target three or more API levels behind the newest | warning | [Play Protect](https://developers.google.com/android/play-protect/warning-dev-guidance) |
| permissions behind "Allow restricted settings" | warning | [Android help](https://support.google.com/android/answer/12623953) |
| signed with the debug key, or `debuggable` | warning | |

The v2 and v3 signatures are verified in full: the key, the certificate, and the digest of the whole file.

## Limits

- "Blocked" means the published rule matches. Google does not say in which countries the Play Protect rule is
  on, exempts apps after an appeal, and can change it any day. Only a phone gives the real answer.
- "Nothing found" is not a promise. Play Protect also judges code, reputation and whether it has seen the app
  before, and none of that is in the file.
- [Developer verification](https://developer.android.com/developer-verification) is due to reach all apps on
  certified phones in 2027. Whether your app is registered is not in the APK, so it is not checked.
- A v1 signature is seen but not verified.
- For an `.aab`, `.apks` or `.xapk`, check the APK that comes out of it.
- The v3 reader is tested with APKs the tests sign themselves, not yet with one signed by Google's tools.

## Prior work

- [apksigner](https://developer.android.com/tools/apksigner) and
  [aapt2](https://developer.android.com/tools/aapt2) come with the Android SDK. They verify the signature and
  print the manifest, and are the reference for both. They do not tell you what Play Protect does with it.
- [VirusTotal](https://www.virustotal.com) answers another question, whether scanners call the app malware.
  Sidemix was clean there and blocked anyway.

## License

MIT
