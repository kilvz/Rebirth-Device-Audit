package com.rebirthroot.audit;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {
    private static final int SAVE_REQUEST = 41;
    private static final int INK = Color.rgb(24, 39, 66);
    private static final int MUTED = Color.rgb(77, 94, 121);
    private static final int BG = Color.rgb(243, 246, 252);
    private static final int BLUE = Color.rgb(36, 99, 235);
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private Button quick, extended, copy, save, share;
    private TextView status, reportView;
    private ProgressBar progress;
    private String report;
    private boolean collecting;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            v.setPadding(bars.left + dp(20), bars.top + dp(12), bars.right + dp(20), bars.bottom + dp(8));
            return insets;
        });
        TextView eyebrow = text("REBIRTH • DEVICE VALIDATION", 11, BLUE, true);
        root.addView(eyebrow);
        TextView title = text("Device audit", 32, INK, true);
        root.addView(title);
        TextView subtitle = text("Collect a local device and APK integrity report for review.", 15, MUTED, false);
        subtitle.setPadding(0, dp(4), 0, dp(13));
        root.addView(subtitle);

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.VERTICAL);
        actions.setPadding(dp(12), dp(10), dp(12), dp(10));
        actions.setBackground(panel(Color.WHITE));
        quick = button("Quick scan", true);
        extended = button("Extended audit · request root", false);
        quick.setOnClickListener(v -> collect(false));
        extended.setOnClickListener(v -> confirmRoot());
        actions.addView(quick, full());
        actions.addView(extended, full());
        TextView privacy = text("Offline. No private app files or raw logs. Review before sharing.", 12, MUTED, false);
        privacy.setPadding(dp(3), dp(6), dp(3), dp(2));
        actions.addView(privacy);
        root.addView(actions, full());

        LinearLayout progressRow = new LinearLayout(this);
        progressRow.setGravity(Gravity.CENTER_VERTICAL);
        progressRow.setPadding(0, dp(12), 0, dp(8));
        progress = new ProgressBar(this, null, android.R.attr.progressBarStyleSmall);
        progressRow.addView(progress, new LinearLayout.LayoutParams(dp(23), dp(23)));
        progress.setVisibility(View.GONE);
        status = text("Ready to collect", 14, MUTED, true);
        status.setPadding(dp(4), 0, 0, 0);
        progressRow.addView(status, new LinearLayout.LayoutParams(0, -2, 1));
        root.addView(progressRow, full());

        ScrollView scroller = new ScrollView(this);
        scroller.setFillViewport(true);
        scroller.setBackground(panel(Color.WHITE));
        reportView = text("Your report will appear here.\n\nQuick scan: device and installed APK metadata, firmware, resource health, SHA-256 digests.\n\nExtended audit: additionally requests root for fixed kernel health and boot security checks.", 13, MUTED, false);
        reportView.setTypeface(Typeface.MONOSPACE);
        reportView.setTextIsSelectable(true);
        reportView.setPadding(dp(14), dp(14), dp(14), dp(14));
        scroller.addView(reportView, new ScrollView.LayoutParams(-1, -2));
        root.addView(scroller, new LinearLayout.LayoutParams(-1, 0, 1));

        LinearLayout exports = new LinearLayout(this);
        exports.setGravity(Gravity.CENTER_VERTICAL);
        exports.setPadding(0, dp(7), 0, 0);
        copy = button("Copy", false);
        save = button("Save JSON", false);
        share = button("Share", false);
        for (Button b : new Button[]{copy, save, share}) exports.addView(b, new LinearLayout.LayoutParams(0, -2, 1));
        root.addView(exports, full());
        copy.setOnClickListener(v -> copyReport());
        save.setOnClickListener(v -> chooseDestination());
        share.setOnClickListener(v -> shareReport());
        setContentView(root);
        if (state != null) report = state.getString("report");
        if (report != null) showReport();
        updateControls();
    }

    private void confirmRoot() {
        new AlertDialog.Builder(this).setTitle("Allow extended audit?")
                .setMessage("Your existing SU manager may prompt for root permission. This app reads only a fixed set of kernel health, boot integrity and module names. It will not modify your device or access private app files. You can deny the request and still receive the standard report.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Request root", (d, w) -> collect(true)).show();
    }

    private void collect(boolean elevated) {
        if (collecting) return;
        collecting = true;
        report = null;
        reportView.setText("Collecting local diagnostics…");
        status.setText(elevated ? "Waiting for SU permission and scanning…" : "Scanning device and public APK files…");
        updateControls();
        worker.execute(() -> {
            try {
                String result = new ReportCollector(getApplicationContext()).collect(elevated).toString(2);
                runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    report = result;
                    collecting = false;
                    showReport();
                    updateControls();
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    collecting = false;
                    status.setText("Collection did not complete. Try again.");
                    reportView.setText("No report saved. The device may have restricted access or interrupted the request.");
                    updateControls();
                });
            }
        });
    }

    private void showReport() {
        status.setText("Report ready · review before exporting");
        reportView.setText(report.length() > 80000
                ? report.substring(0, 80000) + "\n\n[Preview limited. Save JSON to export the entire report.]" : report);
    }

    private void updateControls() {
        quick.setEnabled(!collecting);
        extended.setEnabled(!collecting);
        save.setEnabled(report != null && !collecting);
        boolean safeForTextIntent = report != null && report.length() < 200000 && !collecting;
        copy.setEnabled(safeForTextIntent);
        share.setEnabled(safeForTextIntent);
        progress.setVisibility(collecting ? View.VISIBLE : View.GONE);
    }

    private void copyReport() {
        if (report == null) return;
        ClipboardManager manager = getSystemService(ClipboardManager.class);
        if (manager != null) manager.setPrimaryClip(ClipData.newPlainText("Device audit report", report));
        Toast.makeText(this, "Report copied", Toast.LENGTH_SHORT).show();
    }

    private void shareReport() {
        if (report == null) return;
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_SUBJECT, "Rebirth device audit report");
        intent.putExtra(Intent.EXTRA_TEXT, report);
        startActivity(Intent.createChooser(intent, "Share audit report"));
    }

    private void chooseDestination() {
        if (report == null) return;
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/json");
        intent.putExtra(Intent.EXTRA_TITLE, "rebirth-device-audit.json");
        startActivityForResult(intent, SAVE_REQUEST);
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != SAVE_REQUEST || resultCode != RESULT_OK || data == null || report == null) return;
        Uri uri = data.getData();
        if (uri == null) return;
        final byte[] bytes = report.getBytes(StandardCharsets.UTF_8);
        worker.execute(() -> {
            boolean success;
            try (OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
                if (out == null) throw new IllegalStateException();
                out.write(bytes);
                success = true;
            } catch (Exception e) { success = false; }
            final boolean saved = success;
            runOnUiThread(() -> {
                if (!isFinishing() && !isDestroyed()) Toast.makeText(this,
                        saved ? "JSON report saved" : "Could not save report", Toast.LENGTH_LONG).show();
            });
        });
    }

    @Override protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        if (report != null && report.length() < 100000) out.putString("report", report);
    }

    @Override protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }

    private TextView text(String value, int sp, int color, boolean bold) {
        TextView v = new TextView(this);
        v.setText(value);
        v.setTextSize(sp);
        v.setTextColor(color);
        if (bold) v.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        return v;
    }

    private Button button(String label, boolean primary) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(14);
        b.setTextColor(primary ? Color.WHITE : INK);
        if (primary) b.setBackgroundTintList(android.content.res.ColorStateList.valueOf(BLUE));
        return b;
    }

    private GradientDrawable panel(int color) {
        GradientDrawable p = new GradientDrawable();
        p.setColor(color);
        p.setCornerRadius(dp(17));
        return p;
    }

    private LinearLayout.LayoutParams full() { return new LinearLayout.LayoutParams(-1, -2); }
    private int dp(float v) { return (int) (v * getResources().getDisplayMetrics().density + .5f); }
}
