package com.rebirthroot.audit;

import android.app.ActivityManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.BatteryManager;
import android.os.Build;
import android.os.PowerManager;
import android.os.StatFs;
import android.os.SystemClock;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.time.Instant;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Collects a bounded snapshot, with no background collection or remote destination. */
final class ReportCollector {
    private static final String[] TARGETS = {
            "com.rebirthroot", "me.weishu.kernelsu", "com.rifsxd.ksunext",
            "org.bakasu.bakasu", "com.resukisu.resukisu", "com.kazesu.manager",
            "moe.shizuku.privileged.api"
    };
    private static final long MAX_APK_BYTES = 96L * 1024 * 1024;
    private static final long MAX_ENTRY_BYTES = 32L * 1024 * 1024;
    private static final long MAX_TOTAL_ENTRY_BYTES = 128L * 1024 * 1024;
    private final Context context;

    ReportCollector(Context context) { this.context = context.getApplicationContext(); }

    JSONObject collect(boolean extended) throws Exception {
        JSONObject result = new JSONObject();
        result.put("schema_version", 1);
        result.put("collector_version", "0.1.0");
        result.put("collected_at_utc", Instant.now().toString());
        result.put("device", device());
        result.put("health", health());
        // Ask permission first in extended mode so a prompt isn't delayed by APK hashing.
        result.put("elevated_audit", new JSONObject(extended ? RootProbe.collect()
                : RootProbe.status("not_requested")));
        JSONArray packages = new JSONArray();
        for (String pkg : TARGETS) {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            try {
                packages.put(packageReport(pkg));
            } catch (InterruptedException interrupted) {
                throw interrupted;
            } catch (Exception restricted) {
                JSONObject unavailable = new JSONObject();
                unavailable.put("package", pkg);
                unavailable.put("status", "inspection_incomplete");
                packages.put(unavailable);
            }
        }
        result.put("packages", packages);
        result.put("privacy", "No account identifiers, serial/IMEI, network identifiers, private app files, raw logs, kernel addresses, or automatic upload.");
        return result;
    }

    private JSONObject device() throws Exception {
        JSONObject obj = new JSONObject();
        obj.put("manufacturer", Build.MANUFACTURER);
        obj.put("model", Build.MODEL);
        obj.put("device", Build.DEVICE);
        obj.put("product", Build.PRODUCT);
        obj.put("board", Build.BOARD);
        obj.put("hardware", Build.HARDWARE);
        obj.put("display_build", Build.DISPLAY);
        obj.put("build_fingerprint", Build.FINGERPRINT);
        obj.put("android_version", Build.VERSION.RELEASE);
        obj.put("android_api", Build.VERSION.SDK_INT);
        obj.put("security_patch", Build.VERSION.SECURITY_PATCH);
        obj.put("kernel_release", System.getProperty("os.version", "unknown"));
        obj.put("abis", new JSONArray(java.util.Arrays.asList(Build.SUPPORTED_ABIS)));
        if (Build.VERSION.SDK_INT >= 31) {
            obj.put("soc_manufacturer", Build.SOC_MANUFACTURER);
            obj.put("soc_model", Build.SOC_MODEL);
        }
        return obj;
    }

    private JSONObject health() throws Exception {
        JSONObject obj = new JSONObject();
        obj.put("uptime_seconds", SystemClock.elapsedRealtime() / 1000);
        obj.put("available_processors", Runtime.getRuntime().availableProcessors());
        ActivityManager am = context.getSystemService(ActivityManager.class);
        if (am != null) {
            ActivityManager.MemoryInfo mem = new ActivityManager.MemoryInfo();
            am.getMemoryInfo(mem);
            obj.put("memory_total_bytes", mem.totalMem);
            obj.put("memory_available_bytes", mem.availMem);
            obj.put("low_memory", mem.lowMemory);
        }
        try {
            StatFs fs = new StatFs(context.getFilesDir().getAbsolutePath());
            obj.put("storage_total_bytes", fs.getTotalBytes());
            obj.put("storage_available_bytes", fs.getAvailableBytes());
        } catch (RuntimeException ignored) {}
        PowerManager pm = context.getSystemService(PowerManager.class);
        if (pm != null) obj.put("thermal_status", pm.getCurrentThermalStatus());
        Intent battery = null;
        try {
            battery = context.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        } catch (RuntimeException ignored) {}
        if (battery != null) {
            int level = battery.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
            int scale = battery.getIntExtra(BatteryManager.EXTRA_SCALE, 0);
            if (level >= 0 && scale > 0) obj.put("battery_percent", Math.round(level * 100.0 / scale));
            int temp = battery.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Integer.MIN_VALUE);
            if (temp != Integer.MIN_VALUE) obj.put("battery_temperature_c", temp / 10.0);
            obj.put("battery_status_code", battery.getIntExtra(BatteryManager.EXTRA_STATUS, 0));
        }
        return obj;
    }

    private JSONObject packageReport(String name) throws Exception {
        JSONObject obj = new JSONObject();
        obj.put("package", name);
        PackageManager pm = context.getPackageManager();
        PackageInfo info;
        try {
            info = pm.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES);
        } catch (PackageManager.NameNotFoundException e) {
            obj.put("status", "not_installed_or_not_visible");
            return obj;
        } catch (SecurityException e) {
            obj.put("status", "not_accessible");
            return obj;
        }
        obj.put("status", "installed");
        obj.put("version_name", info.versionName == null ? "unknown" : info.versionName);
        obj.put("version_code", info.getLongVersionCode());
        ApplicationInfo ai = info.applicationInfo;
        if (ai != null) {
            obj.put("min_sdk", ai.minSdkVersion);
            obj.put("target_sdk", ai.targetSdkVersion);
            obj.put("enabled", ai.enabled);
        }
        JSONArray signerDigests = new JSONArray();
        if (info.signingInfo != null) {
            Signature[] signers = info.signingInfo.getApkContentsSigners();
            if (signers != null) for (Signature signer : signers) signerDigests.put(AuditUtils.sha256(signer.toByteArray()));
        }
        obj.put("signer_sha256", signerDigests);
        JSONArray files = new JSONArray();
        if (ai != null && ai.sourceDir != null) {
            files.put(inspectApk(new File(ai.sourceDir), "base"));
            if (ai.splitSourceDirs != null) {
                int cap = Math.min(ai.splitSourceDirs.length, 12);
                for (int i = 0; i < cap; i++) files.put(inspectApk(new File(ai.splitSourceDirs[i]), "split_" + (i + 1)));
                obj.put("split_count", ai.splitSourceDirs.length);
            }
        }
        obj.put("apk_files", files);
        return obj;
    }

    private JSONObject inspectApk(File file, String logicalName) throws Exception {
        JSONObject out = new JSONObject();
        out.put("part", logicalName);
        out.put("bytes", file.length());
        // Do not include the randomized or private installation path.
        if (file.length() <= MAX_APK_BYTES) {
            try (InputStream in = new FileInputStream(file)) {
                out.put("sha256", AuditUtils.sha256(in, MAX_APK_BYTES));
            } catch (Exception ignored) { out.put("sha256_status", "unavailable"); }
        } else out.put("sha256_status", "size_limit");
        JSONArray entries = new JSONArray();
        long budget = MAX_TOTAL_ENTRY_BYTES;
        int relevant = 0;
        try (ZipFile zip = new ZipFile(file)) {
            Enumeration<? extends ZipEntry> iterator = zip.entries();
            while (iterator.hasMoreElements()) {
                if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                ZipEntry entry = iterator.nextElement();
                if (entry.isDirectory() || !AuditUtils.auditEntry(entry.getName())) continue;
                relevant++;
                if (entries.length() >= 96) continue;
                JSONObject item = new JSONObject();
                item.put("file", entry.getName());
                item.put("bytes", entry.getSize());
                long limit = Math.min(budget, MAX_ENTRY_BYTES);
                if (limit <= 0 || entry.getSize() < 0 || entry.getSize() > limit) {
                    item.put("sha256_status", "size_limit");
                } else {
                    try (InputStream in = zip.getInputStream(entry)) {
                        item.put("sha256", AuditUtils.sha256(in, limit));
                        budget -= entry.getSize();
                    } catch (Exception ignored) { item.put("sha256_status", "unavailable"); }
                }
                entries.put(item);
            }
            out.put("inventory_status", "available");
        } catch (InterruptedException e) { throw e; }
        catch (Exception ignored) { out.put("inventory_status", "unavailable"); }
        out.put("native_entry_count", relevant);
        out.put("native_files", entries);
        if (relevant > entries.length()) out.put("inventory_truncated", true);
        return out;
    }
}
