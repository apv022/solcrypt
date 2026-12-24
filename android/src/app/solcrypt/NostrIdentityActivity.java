package app.solcrypt;

import android.content.Intent;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.Toast;
import app.solcrypt.core.Session;
import android.widget.LinearLayout;
import android.widget.ScrollView;

/** Read-only public identity. Never route a signer key to ItemActivity or EditActivity. */
public final class NostrIdentityActivity extends BaseActivity {
    private boolean enrolling;

    @Override protected void onCreate(android.os.Bundle state) {
        super.onCreate(state);
        if (android.os.Build.VERSION.SDK_INT >= 31) getWindow().setHideOverlayWindows(true);
    }

    @Override protected void onPause() {
        super.onPause();
        if (enrolling) finish();
    }

    @Override protected void onResume() {
        super.onResume();
        if (!isFinishing()) refresh();
    }

    @Override void refresh() {
        String hex = getIntent().getStringExtra("key");
        if (!available(this, hex)) { finish(); return; }
        if (enrolling) return;
        setTitle("Nostr identity");
        LinearLayout col = Ui.column(this);
        int pad = Ui.dp(this, 20);
        col.setPadding(pad, pad, pad, pad);
        col.addView(Ui.text(this, "Only public keys are shown. Vault exports exclude this identity. Save a separate encrypted backup for recovery.", 16, R.color.text));
        controls(this, col, hex);
        Button settings = Ui.flat(this, "Nostr settings");
        settings.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                startActivity(new Intent(NostrIdentityActivity.this, SettingsActivity.class));
            }
        });
        col.addView(settings, Ui.matchWrap(this, 14));
        biometricControls(col);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(col);
        setContentView(scroll);
    }

    private void biometricControls(LinearLayout col) {
        final Session session = repo.session();
        final String kid = session.keyring().id;
        final long epoch = session.epoch();
        final boolean enabled = NostrBio.enabled(this, kid);
        String unavailable = NostrBio.unavailable(this);
        if (unavailable != null) {
            col.addView(Ui.text(this, "Password approval required. " + unavailable, 16, R.color.text), Ui.matchWrap(this, 14));
            if (!enabled) return;
        }
        col.addView(Ui.label(this, enabled ? "Biometric approvals enabled" : "Biometric approvals off"), Ui.matchWrap(this, 20));
        col.addView(Ui.text(this, "Use a strong biometric for each Nostr request in this vault. You must still review each request. This does not unlock your vault.", 16, R.color.text), Ui.matchWrap(this, 8));
        EditText pw = Ui.input(this, "Vault master password", true);
        pw.setSaveEnabled(false);
        pw.setFilterTouchesWhenObscured(true);
        if (!enabled) col.addView(pw, Ui.matchWrap(this, 12));
        Button toggle = Ui.button(this, enabled ? "Disable biometric approvals" : "Enable biometric approvals", !enabled);
        toggle.setFilterTouchesWhenObscured(true);
        toggle.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
            if (enrolling || !isResumedNow() || !hasWindowFocus()) return;
            if (enabled) { NostrBio.disable(NostrIdentityActivity.this); refresh(); return; }
            String password = pw.getText().toString();
            pw.setText("");
            enrolling = true;
            toggle.setEnabled(false);
            repo.bg.execute(new Runnable() { public void run() {
                boolean valid = false;
                try { repo.checkPassword(password, false); valid = true; } catch (Exception ignored) {}
                final boolean verified = valid;
                runOnUiThread(new Runnable() { public void run() {
                    enrolling = false;
                    if (isFinishing() || isDestroyed() || !isResumedNow() || !hasWindowFocus() ||
                            session != repo.session() || epoch != session.epoch() || repo.vault() == null) return;
                    try {
                        if (!verified || !kid.equals(session.keyring().id)) throw new SecurityException();
                        NostrBio.enable(NostrIdentityActivity.this, kid);
                        Toast.makeText(NostrIdentityActivity.this, "Biometric approvals enabled for this vault. Review and confirm each request.", Toast.LENGTH_LONG).show();
                    } catch (Exception e) {
                        Toast.makeText(NostrIdentityActivity.this, "Could not enable biometric approvals. Check your master password and fingerprint settings.", Toast.LENGTH_LONG).show();
                    }
                    refresh();
                }});
            }});
        }});
        col.addView(toggle, Ui.matchWrap(this, 12));
    }

    @Override public boolean dispatchTouchEvent(android.view.MotionEvent event) {
        if ((event.getFlags() & (android.view.MotionEvent.FLAG_WINDOW_IS_OBSCURED | android.view.MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) != 0) {
            finish();
            return true;
        }
        return super.dispatchTouchEvent(event);
    }

    private static boolean available(BaseActivity screen, String hex) {
        app.solcrypt.core.Vault vault = screen.repo.vault();
        return vault != null && vault.nostrKeys().contains(hex);
    }

    static void controls(final BaseActivity screen, LinearLayout nostr, final String hex) {
        for (final String value : new String[]{app.solcrypt.core.Nostr.npub(hex), hex}) {
            nostr.addView(Ui.label(screen, value.startsWith("npub") ? "Public identity" : "Hex public key"), Ui.matchWrap(screen, 18));
            nostr.addView(Ui.text(screen, value, 16, R.color.text), Ui.matchWrap(screen, 6));
            Button copy = Ui.flat(screen, value.startsWith("npub") ? "Copy npub" : "Copy hex");
            copy.setOnClickListener(new View.OnClickListener() {
                public void onClick(View b) { if (available(screen, hex)) Clip.copy(screen, "Public key", value, false); }
            });
            nostr.addView(copy, Ui.matchWrap(screen, 6));
        }
        Button backup = Ui.flat(screen, "Encrypted backup");
        backup.setOnClickListener(new View.OnClickListener() {
            public void onClick(View b) {
                if (available(screen, hex)) screen.startActivity(new Intent(screen, NostrBackupActivity.class).putExtra("key", hex));
            }
        });
        nostr.addView(backup, Ui.matchWrap(screen, 12));
    }
}
