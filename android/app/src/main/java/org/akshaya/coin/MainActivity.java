package org.akshaya.coin;

import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import com.chaquo.python.PyException;
import com.chaquo.python.PyObject;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;

import java.io.File;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends AppCompatActivity {
    private final ExecutorService work = Executors.newSingleThreadExecutor();
    private TextView status;
    private TextView result;
    private Button[] actions;
    private PyObject api;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        status = findViewById(R.id.status);
        result = findViewById(R.id.result);
        actions = new Button[]{
                findViewById(R.id.mine_button),
                findViewById(R.id.join_button),
                findViewById(R.id.share_button),
                findViewById(R.id.send_button),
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
        actions[2].setOnClickListener(v -> runCall("Preparing the share link…", () ->
                api.callAttr("share_link", networkDir()).toString(), true));
        actions[3].setOnClickListener(v -> askSend());
        actions[4].setOnClickListener(v -> runCall("Reading the recovery code…", () ->
                api.callAttr("recovery_code", networkDir()).toString(), false));
        actions[5].setOnClickListener(v -> askRestore());
        actions[6].setOnClickListener(v -> runCall("Reading the supply schedule…", () ->
                api.callAttr("supply_schedule").toString(), false));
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
        LinearLayout form = form(address, amount);
        new AlertDialog.Builder(this)
                .setTitle("Send")
                .setView(form)
                .setPositiveButton("Send", (dialog, which) -> runCall("Sending…", () ->
                        api.callAttr(
                                "send_payment",
                                networkDir(),
                                address.getText().toString(),
                                amount.getText().toString()
                        ).toString(), false))
                .setNegativeButton("Cancel", null)
                .show();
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
            String text;
            boolean ok = true;
            try {
                text = call.run();
            } catch (RuntimeException e) {
                ok = false;
                text = e.getMessage() == null ? e.toString() : e.getMessage();
            }
            String shown = text;
            boolean shareNow = share && ok;
            runOnUiThread(() -> {
                result.setText(shown);
                setBusy(false, getString(R.string.ready));
                if (shareNow) {
                    Intent intent = new Intent(Intent.ACTION_SEND);
                    intent.setType("text/plain");
                    intent.putExtra(Intent.EXTRA_TEXT, shown);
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
