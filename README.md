# Rebirth Device Audit (0.1.0)

Standalone Android diagnostics application. This project is separate from RebirthRoot and does not install or obtain root. It supports Android 11+ and is intended for the CM7 Android 16 device.

## What it collects

**Quick scan**: firmware and Android build (including build fingerprint), kernel release, hardware/ABI, uptime, memory, available storage, battery and thermal status. It checks the installed package metadata, signing-certificate SHA-256 fingerprints, APK hashes and bounded native `.so`/`.ko` inventories for RebirthRoot, KernelSU, KernelSU Next, BakaSU/ReSukiSU, KazeSU, and Shizuku. It only reads public installed APK files through Android package metadata. Missing packages or unreadable archives are reported rather than bypassed.

**Extended audit**: an explicit confirmation requests a root grant through the existing `su` manager. Only fixed, read-only checks are performed: reported UID, SELinux mode, kernel taint, verified boot/bootloader state and up to 128 loaded module names. No kernel pointers, addresses, raw logs, private app files, account/device serial/IMEI or unrelated app inventory are collected. No arbitrary command entry is exposed. A denied or timed-out request is recorded and the ordinary scan can still finish. Root state reported by the device is not independent attestation.

The project requests no Android permissions, including no Internet or broad package visibility permission. All data remains in the app until you choose Copy, Save JSON, or Share. Review the report before sharing. It may identify your firmware and installed root-management tools.

## Build this diagnostics app

Open this directory in Android Studio. The project uses the same AGP 9.1.1, SDK 36, and Java 17 language level as the RebirthRoot repository; use an appropriate locally installed Gradle and JDK (the RebirthRoot workstation documents JDK 21). No Gradle wrapper binary or signing key is bundled. With a compatible Gradle installation and Android SDK configured, run `gradle :app:assembleDebug` from the project root. The debug APK is under `app/build/outputs/apk/debug/`. This is a separate application ID (`com.rebirthroot.audit`).

## Collect and deliver a report

1. Open the app. Choose **Quick scan** or **Extended audit · request root**.
2. If extended, review the consent dialog and approve the request in your existing root manager only if you want to grant access.
3. Review the result, then choose **Save JSON**. Attach `rebirth-device-audit.json` to your conversation for analysis.
4. If you want, revoke the audit app's SU grant afterward in your manager. Reports are not automatically uploaded.

For a before/after comparison, save reports from the two observed device states with distinguishable file names. This report is a read-only snapshot, not a hardware stress test or proof of compatibility with all apps.

## Tests and limitations

The host-side tests in `tests/AuditSelfTest.java` use inert fixtures; do not execute `su` in them. Build Android code only with a configured Android SDK. APK signing, app installation, root prompting, file permissions on specific Android builds, and real device performance need on-device verification. APK signing fingerprints are evidence for comparison, not proof of trust by themselves. APK inventory is bounded and reports unavailable or truncated entries.
