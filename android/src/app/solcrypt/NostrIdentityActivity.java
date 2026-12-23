package app.solcrypt;

import android.content.Intent;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;

/** Read-only public identity. Never route a signer key to ItemActivity or EditActivity. */
public final class NostrIdentityActivity extends BaseActivity {
    @Override protected void onResume() {
        super.onResume();
        if (!isFinishing()) refresh();
    }

    @Override void refresh() {
        String hex = getIntent().getStringExtra("key");
        if (!available(this, hex)) { finish(); return; }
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
        col.addView(settings);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(col);
        setContentView(scroll);
    }

    private static boolean available(BaseActivity screen, String hex) {
        app.solcrypt.core.Vault vault = screen.repo.vault();
        return vault != null && vault.nostrKeys().contains(hex);
    }

    static void controls(final BaseActivity screen, LinearLayout nostr, final String hex) {
        for (final String value : new String[]{app.solcrypt.core.Nostr.npub(hex), hex}) {
            nostr.addView(Ui.text(screen, value, 14, R.color.text));
            Button copy = Ui.flat(screen, value.startsWith("npub") ? "Copy npub" : "Copy hex");
            copy.setOnClickListener(new View.OnClickListener() {
                public void onClick(View b) { if (available(screen, hex)) Clip.copy(screen, "Public key", value, false); }
            });
            nostr.addView(copy);
        }
        Button backup = Ui.flat(screen, "Encrypted backup");
        backup.setOnClickListener(new View.OnClickListener() {
            public void onClick(View b) {
                if (available(screen, hex)) screen.startActivity(new Intent(screen, NostrBackupActivity.class).putExtra("key", hex));
            }
        });
        nostr.addView(backup);
    }
}
