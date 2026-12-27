package com.rebirthroot.audit;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;

/** Pure helpers: reads only, never loads or executes a file. */
final class AuditUtils {
    private AuditUtils() {}

    static String sha256(InputStream stream, long maxBytes) throws IOException {
        MessageDigest digest;
        try { digest = MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
        byte[] buf = new byte[32768];
        long total = 0;
        int read;
        while ((read = stream.read(buf)) != -1) {
            if (Thread.currentThread().isInterrupted()) throw new IOException("cancelled");
            total += read;
            if (total > maxBytes) throw new IOException("size limit exceeded");
            digest.update(buf, 0, read);
        }
        return hex(digest.digest());
    }

    static String sha256(byte[] bytes) {
        try { return hex(MessageDigest.getInstance("SHA-256").digest(bytes)); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    private static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) result.append(String.format(Locale.ROOT, "%02x", value & 255));
        return result.toString();
    }

    static boolean auditEntry(String name) {
        if (name == null || name.startsWith("/") || name.contains("..") || name.contains("\\")) return false;
        // Public APK content only. Never unpack the archive or inspect private app files.
        return name.matches("lib/[A-Za-z0-9_-]+/[A-Za-z0-9_.+-]+\\.so")
                || name.matches("assets/(?:[A-Za-z0-9_.+-]+/)*[A-Za-z0-9_.+-]+\\.ko");
    }
}
