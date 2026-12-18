package org.akshaya.coin;

import android.content.Intent;
import android.net.Uri;
import android.net.wifi.WifiManager;
import android.os.Bundle;
import android.text.InputType;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import com.chaquo.python.PyException;
import com.chaquo.python.PyObject;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import androidx.core.content.FileProvider;

public class MainActivity extends AppCompatActivity {
    private final ExecutorService work = Executors.newSingleThreadExecutor();
    private TextView status;
    private TextView result;
    private Button[] actions;
    private PyObject api;
    private final ActivityResultLauncher<String[]> pickBundle =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), this::acceptPickedBundle);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        status = findViewById(R.id.status);
        result = findViewById(R.id.result);
        actions = new Button[]{
                findViewById(R.id.mine_button),
                findViewById(R.id.join_button),
                findViewById(R.id.sentinel_button),
                findViewById(R.id.share_button),
                findViewById(R.id.send_button),
                findViewById(R.id.portal_button),
                findViewById(R.id.recovery_button),
                findViewById(R.id.restore_button),
                findViewById(R.id.schedule_button),
        };

        if (!Python.isStarted()) {
            Python.start(new AndroidPlatform(this));
        }
        api = Python.getInstance().getModule("akshaya_app");

        actions[0].setOnClickListener(v -> runCall("Mining one block on this phone…", () ->
                api.callAttr("mine_on_phone", phoneDir()).toString(), false));
        actions[1].setOnClickListener(v -> runCall("Joining the primary node…", () ->
                api.callAttr("join_network", networkDir()).toString(), false));
        actions[2].setOnClickListener(v -> askSentinel());
        actions[3].setOnClickListener(v -> runCall("Preparing the share link…", () ->
                api.callAttr("share_link", networkDir()).toString(), true));
        actions[4].setOnClickListener(v -> askSend());
        actions[5].setOnClickListener(v -> askPortal());
        actions[6].setOnClickListener(v -> runCall("Reading the recovery code…", () ->
                api.callAttr("recovery_code", networkDir()).toString(), false));
        actions[7].setOnClickListener(v -> askRestore());
        actions[8].setOnClickListener(v -> runCall("Reading the supply schedule…", () ->
                api.callAttr("supply_schedule").toString(), false));
        work.execute(() -> {
            String notice;
            try {
                notice = api.callAttr("update_notice").toString();
            } catch (RuntimeException e) {
                notice = "";
            }
            if (notice == null || notice.isEmpty()) {
                return;
            }
            String shown = notice;
            runOnUiThread(() -> result.setText(shown));
        });
    }

    private void askSentinel() {
        new AlertDialog.Builder(this)
                .setTitle("Sentinel")
                .setMessage("Mining does not need the internet. Pass the public bundle to another phone, or accept a bundle that reached you. Fee 0.")
                .setPositiveButton("Pass along", (dialog, which) -> runCall(
                        "Looking for a nearby sentinel…",
                        () -> api.callAttr("sentinel_pass", networkDir()).toString(),
                        true))
                .setNeutralButton("Accept bundle", (dialog, which) ->
                        pickBundle.launch(new String[]{"*/*"}))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void acceptPickedBundle(Uri uri) {
        if (uri == null) {
            return;
        }
        runCall("Reading the sentinel bundle…", () -> {
            File dest = new File(getCacheDir(), "incoming.bundle");
            try (InputStream in = getContentResolver().openInputStream(uri);
                 FileOutputStream out = new FileOutputStream(dest)) {
                if (in == null) {
                    throw new IllegalStateException("could not read that bundle");
                }
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) >= 0) {
                    out.write(buf, 0, n);
                }
            } catch (java.io.IOException e) {
                throw new IllegalStateException("could not read that bundle");
            }
            return api.callAttr("accept_bundle", networkDir(), dest.getAbsolutePath()).toString();
        }, false);
    }

    private String phoneDir() {
        File dir = new File(getFilesDir(), "phone");
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IllegalStateException("could not create the phone chain folder");
        }
        return dir.getAbsolutePath();
    }

    private String networkDir() {
        File dir = new File(getFilesDir(), "network");
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IllegalStateException("could not create the network folder");
        }
        return dir.getAbsolutePath();
    }

    private void askSend() {
        EditText address = field("Address", InputType.TYPE_CLASS_TEXT);
        EditText amount = field("Amount", InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL);
        EditText rail = field("Rail, or blank for Akshaya", InputType.TYPE_CLASS_TEXT);
        LinearLayout form = form(address, amount, rail);
        new AlertDialog.Builder(this)
                .setTitle("Send")
                .setView(form)
                .setPositiveButton("Send", (dialog, which) -> runCall("Sending…", () ->
                        api.callAttr(
                                "send_payment",
                                networkDir(),
                                address.getText().toString(),
                                amount.getText().toString(),
                                "",
                                rail.getText().toString()
                        ).toString(), false))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void askPortal() {
        EditText address = field("Address, or blank to show a hidden payment", InputType.TYPE_CLASS_TEXT);
        EditText amount = field("Amount", InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL);
        EditText rail = field("Rail, or blank for Akshaya", InputType.TYPE_CLASS_TEXT);
        EditText want = field("Want asset to swap, or blank to pay", InputType.TYPE_CLASS_TEXT);
        LinearLayout form = form(address, amount, rail, want);
        new AlertDialog.Builder(this)
                .setTitle("Portal")
                .setMessage("Show publishes the payment. Hide seals it on this phone and leaves the amount and destination off the screen. A swap records a bid. It does not pay Bitcoin or any other network.")
                .setView(form)
                .setPositiveButton("Show", (dialog, which) -> runPortal(address, amount, rail, want, "show"))
                .setNeutralButton("Hide", (dialog, which) -> runPortal(address, amount, rail, want, "hide"))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void runPortal(EditText address, EditText amount, EditText rail, EditText want, String visibility) {
        runCall(visibility.equals("hide") ? "Sealing the payment…" : "Opening the portal…", () ->
                api.callAttr(
                        "open_portal",
                        networkDir(),
                        address.getText().toString(),
                        amount.getText().toString(),
                        rail.getText().toString(),
                        want.getText().toString(),
                        visibility
                ).toString(), false);
    }

    private void askRestore() {
        EditText code = field("Recovery code", InputType.TYPE_CLASS_TEXT);
        new AlertDialog.Builder(this)
                .setTitle("Restore wallet")
                .setView(form(code))
                .setPositiveButton("Restore", (dialog, which) -> runCall("Restoring the wallet…", () ->
                        api.callAttr("restore_wallet", networkDir(), code.getText().toString()).toString(), false))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private EditText field(String hint, int inputType) {
        EditText input = new EditText(this);
        input.setHint(hint);
        input.setInputType(inputType);
        input.setTextColor(getColor(R.color.ink));
        input.setHintTextColor(getColor(R.color.muted));
        return input;
    }

    private LinearLayout form(EditText... fields) {
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        form.setPadding(pad, pad, pad, 0);
        for (EditText field : fields) {
            form.addView(field);
        }
        return form;
    }

    private void runCall(String label, Call call, boolean share) {
        setBusy(true, label);
        work.execute(() -> {
            WifiManager.MulticastLock multicast = null;
            try {
                WifiManager wifi = (WifiManager) getApplicationContext().getSystemService(WIFI_SERVICE);
                if (wifi != null) {
                    multicast = wifi.createMulticastLock("akshaya-sentinel");
                    multicast.setReferenceCounted(false);
                    multicast.acquire();
                }
            } catch (RuntimeException ignored) {
                multicast = null;
            }
            String text;
            boolean ok = true;
            try {
                text = call.run();
            } catch (RuntimeException e) {
                ok = false;
                text = e.getMessage() == null ? e.toString() : e.getMessage();
            } finally {
                if (multicast != null && multicast.isHeld()) {
                    multicast.release();
                }
            }
            String shown = text;
            boolean shareNow = share && ok;
            runOnUiThread(() -> {
                String path = null;
                StringBuilder visible = new StringBuilder();
                for (String line : shown.split("\n", -1)) {
                    if (line.startsWith("bundle-path:")) {
                        path = line.substring("bundle-path:".length()).trim();
                    } else {
                        visible.append(line).append('\n');
                    }
                }
                result.setText(visible.toString());
                setBusy(false, getString(R.string.ready));
                if (!shareNow) {
                    return;
                }
                Intent intent = new Intent(Intent.ACTION_SEND);
                if (path != null) {
                    File file = new File(path);
                    Uri uri = FileProvider.getUriForFile(this, getPackageName() + ".files", file);
                    intent.setType("application/octet-stream");
                    intent.putExtra(Intent.EXTRA_STREAM, uri);
                    intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                    intent.putExtra(Intent.EXTRA_TEXT, visible.toString());
                    startActivity(Intent.createChooser(intent, "Carry the sentinel bundle"));
                } else {
                    intent.setType("text/plain");
                    intent.putExtra(Intent.EXTRA_TEXT, visible.toString());
                    startActivity(Intent.createChooser(intent, "Share Akshaya"));
                }
            });
        });
    }

    private void setBusy(boolean busy, String label) {
        status.setText(label);
        for (Button action : actions) {
            action.setEnabled(!busy);
        }
    }

    @Override
    protected void onDestroy() {
        work.shutdown();
        super.onDestroy();
    }

    private interface Call {
        String run();
    }
}
