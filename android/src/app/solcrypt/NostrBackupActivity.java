package app.solcrypt;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Toast;

import app.solcrypt.core.MapOp;
import app.solcrypt.core.Nostr;
import app.solcrypt.core.Session;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;

/** Owner-only storage access framework flow. Only ciphertext crosses the provider boundary. */
public final class NostrBackupActivity extends BaseActivity {
    private Session session;
    private long epoch;
    private String key;
    private Uri file;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (state != null || repo.vault() == null) { finish(); return; }
        session = repo.session();
        epoch = session.epoch();
        key = getIntent().getStringExtra("key");
        Intent i = new Intent(key == null ? Intent.ACTION_OPEN_DOCUMENT : Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE).setType("application/json");
        if (key != null) i.putExtra(Intent.EXTRA_TITLE, "nostr-" + key.substring(0,12) + ".json");
        try { startActivityForResult(i, 1); } catch (RuntimeException e) { done(false); }
    }

    private boolean current() {
        return !isFinishing() && !isDestroyed() && session == repo.session()
                && session.epoch() == epoch && session.unlocked();
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != 1 || result != RESULT_OK || data == null || data.getData() == null || !current()) {
            finish();
            return;
        }
        file = data.getData();
        if (!"content".equals(file.getScheme())) { finish(); return; }
        LinearLayout col = Ui.column(this);
        int pad = Ui.dp(this, 18);
        col.setPadding(pad, pad, pad, pad);
        col.addView(Ui.title(this, key == null ? "Restore Nostr identity" : "Encrypted Nostr backup"));
        col.addView(Ui.text(this, key == null ? "Restore the identity without granting client access." :
                "Anyone with the file and passphrase can sign as you. Use a distinct passphrase with at least 12 characters.", 15, R.color.text));
        final EditText master = Ui.input(this, "Vault master password", true);
        final EditText pass = Ui.input(this, "Backup passphrase", true);
        final EditText confirm = Ui.input(this, "Confirm passphrase", true);
        col.addView(master);
        col.addView(pass);
        if (key != null) col.addView(confirm);
        final Button submit = Ui.button(this, key == null ? "Restore" : "Save encrypted backup", true);
        submit.setFilterTouchesWhenObscured(true);
        submit.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                if (!current() || !hasWindowFocus()) return;
                final String pw = master.getText().toString(), phrase = pass.getText().toString();
                if (key != null && (pw.equals(phrase) || phrase.codePointCount(0, phrase.length()) < 12 || !phrase.equals(confirm.getText().toString()))) {
                    pass.setError("Choose a distinct passphrase and confirm it");
                    return;
                }
                submit.setEnabled(false);
                master.setText(""); pass.setText(""); confirm.setText("");
                repo.bg.execute(new Runnable() {
                    public void run() {
                        try {
                            repo.checkPassword(pw, false);
                            if (!current()) throw new SecurityException();
                            if (key == null) {
                                byte[] buf = new byte[8193];
                                int used = 0;
                                try (InputStream in = getContentResolver().openInputStream(file)) {
                                    while (used < buf.length) {
                                        int n = in.read(buf, used, buf.length - used);
                                        if (n < 0) break;
                                        if (n == 0) throw new SecurityException();
                                        used += n;
                                    }
                                }
                                if (used == buf.length) throw new SecurityException();
                                MapOp op = Nostr.restore(session, new String(buf, 0, used, StandardCharsets.UTF_8), phrase);
                                synchronized (session) {
                                    if (!current()) throw new SecurityException();
                                    repo.commit(Collections.singletonList(op));
                                }
                            } else {
                                String encrypted = Nostr.backup(session, key, phrase);
                                if (!current()) throw new SecurityException();
                                try (OutputStream out = getContentResolver().openOutputStream(file, "wt")) {
                                    out.write(encrypted.getBytes(StandardCharsets.UTF_8));
                                }
                            }
                            done(true);
                        } catch (Exception | LinkageError e) { done(false); }
                    }
                });
            }
        });
        col.addView(submit);
        setContentView(col);
    }

    private void done(final boolean ok) {
        runOnUiThread(new Runnable() {
            public void run() {
                Toast.makeText(NostrBackupActivity.this, ok ? "Nostr operation complete" : "Nostr operation failed", Toast.LENGTH_LONG).show();
                finish();
            }
        });
    }
}
