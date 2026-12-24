package app.solcrypt;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ScrollView;

/** What the trial copy is and how to try it. */
public final class TrialActivity extends android.app.Activity {
    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        LinearLayout col = Ui.column(this);
        int pad = Ui.dp(this, 20);
        col.setPadding(pad, pad, pad, pad);
        col.addView(Ui.title(this, "SolCrypt Trial"));
        for (String s : new String[]{
                "This is a separate copy for trying website sign-in. It has its own made-up Nostr account and can't see your real SolCrypt or your passwords.",
                "1. Open Freeman Market and choose to sign in with your signer app.",
                "2. Pick SolCrypt Trial if Android asks. The password is: " + Trial.PASSWORD,
                "3. List something. When a notification says Freeman needs you, tap it, read it and approve.",
                "Anything you list with it is public. Take it down again in Freeman when you're done."})
            col.addView(Ui.text(this, s, 16, R.color.text), Ui.matchWrap(this, 12));
        button(col, "Open Freeman Market", new Intent(Intent.ACTION_VIEW, Uri.parse("https://freeman.solarae.io/#/sell")));
        button(col, "Connected websites", new Intent(this, RemoteActivity.class));
        ScrollView sv = new ScrollView(this);
        sv.addView(col);
        setContentView(sv);
    }

    private void button(LinearLayout col, String text, final Intent go) {
        android.widget.Button b = Ui.button(this, text, true);
        b.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
            try { startActivity(go); } catch (android.content.ActivityNotFoundException e) { /* no browser */ }
        } });
        col.addView(b, Ui.matchWrap(this, 16));
    }
}
