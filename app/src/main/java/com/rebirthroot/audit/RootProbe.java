package com.rebirthroot.audit;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/** Optional, fixed, read-only checks using a root grant from the user's SU manager. */
final class RootProbe {
    private static final String COMMAND =
            "u=$(id -u 2>/dev/null); printf 'uid=%s\\n' \"$u\"; "
            + "[ \"$u\" = 0 ] || exit 1; "
            + "printf 'selinux=%s\\n' \"$(getenforce 2>/dev/null)\"; "
            + "printf 'kernel_taint=%s\\n' \"$(cat /proc/sys/kernel/tainted 2>/dev/null)\"; "
            + "printf 'verified_boot=%s\\n' \"$(getprop ro.boot.verifiedbootstate)\"; "
            + "printf 'bootloader_locked=%s\\n' \"$(getprop ro.boot.flash.locked)\"; "
            // Never emit module addresses, dependency lists, kernel pointers or raw logs.
            + "if [ -r /proc/modules ]; then "
            + "printf 'module_list=available\\n'; "
            + "awk 'NR <= 128 { print \"module=\" $1 }' /proc/modules; "
            + "else printf 'module_list=unavailable\\n'; fi";
    private static final int OUTPUT_LIMIT = 16384;

    private RootProbe() {}

    static Map<String, Object> collect() {
        Process process = null;
        Thread reader = null;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            // User's existing root manager decides whether to grant permission.
            process = new ProcessBuilder("su", "-c", COMMAND).redirectErrorStream(true).start();
            final InputStream stream = process.getInputStream();
            reader = new Thread(() -> {
                try (InputStream in = stream) {
                    byte[] buf = new byte[1024];
                    int read;
                    while ((read = in.read(buf)) != -1) {
                        synchronized (captured) {
                            int room = OUTPUT_LIMIT - captured.size();
                            if (room > 0) captured.write(buf, 0, Math.min(room, read));
                        }
                    }
                } catch (Exception ignored) { /* No raw errors or file paths in the report. */ }
            }, "root-audit-read");
            reader.setDaemon(true);
            reader.start();
            if (!process.waitFor(35, TimeUnit.SECONDS)) {
                return status("timed_out_or_permission_pending");
            }
            reader.join(1000);
            String output;
            synchronized (captured) { output = captured.toString(StandardCharsets.UTF_8.name()); }
            return parse(output, process.exitValue());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return status("cancelled");
        } catch (Exception e) {
            return status("su_unavailable_or_denied");
        } finally {
            if (process != null) {
                if (process.isAlive()) process.destroyForcibly();
                try { process.getInputStream().close(); } catch (Exception ignored) {}
                try { process.getOutputStream().close(); } catch (Exception ignored) {}
            }
        }
    }

    static Map<String, Object> status(String reason) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("status", reason);
        return result;
    }

    /** Only allow typed diagnostic fields. Discard banners, errors and unrecognized output. */
    static Map<String, Object> parse(String output, int exitCode) {
        Map<String, Object> values = status("su_unavailable_or_denied");
        List<String> modules = new ArrayList<>();
        boolean uidZero = false;
        String moduleList = "unavailable";
        Map<String, Object> safe = new LinkedHashMap<>();
        for (String line : output.split("\\R")) {
            int equals = line.indexOf('=');
            if (equals <= 0) continue;
            String key = line.substring(0, equals);
            String value = line.substring(equals + 1).trim();
            switch (key) {
                case "uid": uidZero = "0".equals(value); break;
                case "selinux":
                    if (value.matches("Enforcing|Permissive|Disabled")) safe.put(key, value);
                    break;
                case "kernel_taint":
                    if (value.matches("[0-9]{1,20}")) safe.put(key, value);
                    break;
                case "verified_boot":
                    if (value.matches("green|yellow|orange|red")) safe.put(key, value);
                    break;
                case "bootloader_locked":
                    if (value.matches("[01]")) safe.put(key, "1".equals(value));
                    break;
                case "module_list":
                    if (value.equals("available")) moduleList = value;
                    break;
                case "module":
                    if (modules.size() < 128 && value.matches("[A-Za-z0-9_-]{1,100}")) modules.add(value);
                    break;
                default: break;
            }
        }
        if (!uidZero || exitCode != 0) return values;
        values.put("status", "granted_reported");
        values.put("uid", 0);
        values.putAll(safe);
        values.put("module_list", moduleList);
        if (moduleList.equals("available")) {
            values.put("modules", modules);
            values.put("module_list_limit", 128);
        }
        return values;
    }
}
