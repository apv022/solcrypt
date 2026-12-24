package test.nip55;

import android.content.Intent;
import android.net.Uri;
import android.widget.TextView;

public class Client extends android.app.Activity {
    String key, lastId;
    int step;
    @Override public void onCreate(android.os.Bundle b) {
        super.onCreate(b);
        Intent view = new Intent(Intent.ACTION_VIEW, Uri.parse("nostrsigner:"));
        if (getPackageManager().queryIntentActivities(view, 0).stream().noneMatch(
                x -> "app.solcrypt".equals(x.activityInfo.packageName))) throw new AssertionError("hidden");
        android.util.Log.i("SolCryptFixture", getIntent().hasExtra("mode") ? "probe started" : "suite started");
        request();
    }
    void request() {
        String payload = step == 4 ? "{malformed" : step == 5 ?
            "{\"kind\":1,\"created_at\":" + System.currentTimeMillis()/1000 + ",\"content\":\"Disposable note\",\"tags\":[],\"pubkey\":\"" + key + "\",\"sig\":\"\"}" : "";
        if (step == 6) payload = "{\"kind\":0,\"created_at\":" + System.currentTimeMillis()/1000
            + ",\"content\":\"{\\\"name\\\":\\\"demo\\\"}\",\"tags\":[[\"name\",\"demo\"]],\"pubkey\":\"" + key + "\",\"sig\":\"\"}";
        Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse("nostrsigner:"+payload)).setPackage("app.solcrypt");
        i.putExtra("type",step >= 4 ? "sign_event" : step == 3 ? "nip44_decrypt" : "get_public_key");
        if (step == 2) i.addCategory(Intent.CATEGORY_BROWSABLE);
        if (step >= 4) i.putExtra("current_user",key);
        i.putExtra("id","probe-"+getTaskId()+"-"+android.os.SystemClock.elapsedRealtime()+"-"+step);
        lastId=i.getStringExtra("id");
        startActivityForResult(i,step);
    }
    @Override protected void onActivityResult(int code,int status,Intent data) {
        android.util.Log.i("SolCryptFixture", status == RESULT_OK ? "result delivered" : "cancelled result");
        if (code!=step || data==null || !lastId.equals(data.getStringExtra("id"))) throw new AssertionError("unexpected result");
        String mode = getIntent().getStringExtra("mode");
        boolean failure = mode == null ? step>=2 && step<=4 :
            "locked".equals(mode) || "expired".equals(mode) || "muted".equals(mode);
        if (status!=(failure ? RESULT_CANCELED : RESULT_OK)) throw new AssertionError("wrong failure classification");
        if (failure && data.hasExtra("rejected")) throw new AssertionError("false user rejection");
        if (mode != null) {
            if ("password".equals(mode)) {
                if (data.hasExtra("event") || !data.getStringExtra("result").matches("[0-9a-f]{64}")) throw new AssertionError();
            } else if ((!failure && !data.getBooleanExtra("rejected",false)) || data.hasExtra("result") || data.hasExtra("event")) {
                throw new AssertionError("unexpected disclosure");
            }
            android.util.Log.i("SolCryptFixture", "password".equals(mode) ? "verified public key" : "verified refusal");
            TextView report = new TextView(this);
            report.setText(mode + " passed");
            setContentView(report);
            return;
        }
        if (step==1) {
            key=data.getStringExtra("result");
            if (!key.matches("[0-9a-f]{64}") || !"app.solcrypt".equals(data.getStringExtra("package"))) throw new AssertionError();
        } else if (step>=5) {
            String sig=data.getStringExtra("result");
            if (!data.getStringExtra("event").contains(key) || !sig.matches("[0-9a-f]{128}") || !data.getStringExtra("event").contains(sig)) throw new AssertionError();
            if (!data.getStringExtra("event").contains("\"kind\":"+(step==5 ? 1 : 0))) throw new AssertionError();
            if (step==5) {step++; request(); return;}
            TextView t=new TextView(this);t.setText("NIP55 passed");setContentView(t);return;
        } else if ((!failure && !data.getBooleanExtra("rejected",false)) || data.hasExtra("result") || data.hasExtra("event")) throw new AssertionError();
        step++;
        request();
    }
}
