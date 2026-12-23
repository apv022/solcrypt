package app.solcrypt.test;

import static app.solcrypt.test.T.*;

import app.solcrypt.core.AppDomains;
import app.solcrypt.core.AutofillPick;
import app.solcrypt.core.AutofillTarget;
import app.solcrypt.core.Clock;
import app.solcrypt.core.FormFields;
import app.solcrypt.core.Item;
import app.solcrypt.core.Json;
import app.solcrypt.core.MapOp;
import app.solcrypt.core.RecentFills;
import app.solcrypt.core.Vault;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** The autofill picker for apps with no linked login: ranking, "Remember for", multi-step sign-ins. */
final class AutofillPickTest {
    static String add(Vault v, String name, String... urls) throws Exception {
        String[] id = new String[1];
        v.add("login", Json.map("name", name, "user", "u-" + name, "pass", "p", "urls", new ArrayList<Object>(Arrays.asList((Object[]) urls))), 1, id);
        return id[0];
    }

    static List<String> names(List<Item> items) {
        List<String> out = new ArrayList<>();
        for (Item it : items) out.add(it.name());
        return out;
    }

    static void register() {
        test("autofill: a login saved for twitter.com is offered on x.com, after x.com's own", new T.Case() { public void run() throws Exception {
            Vault v = new Vault(new Clock("d"));
            add(v, "Twitter", "https://twitter.com");
            add(v, "X", "https://x.com");
            add(v, "Bank", "https://bank.com");
            eq(Arrays.asList("X", "Twitter"), names(v.match("https://x.com")), "same domain first, then equivalent");
            eq(Arrays.asList("Twitter", "X"), names(v.match("https://mobile.twitter.com")), "and the other way round");
            eq(0, v.match("androidapp://com.twitter.android").size(), "an app matches only a login linked to it");
        }});

        test("autofill: an https login on a plain http page is asked about, and kept from being changed there", new T.Case() { public void run() throws Exception {
            Vault v = new Vault(new Clock("d"));
            Item bank = v.get(add(v, "Bank", "https://bank.com")), other = v.get(add(v, "Other", "https://other.com")),
                    router = v.get(add(v, "Router", "http://192.168.1.1")), none = v.get(add(v, "No site"));
            check(AutofillPick.unsafe(bank, "http://bank.com"), "its own site, insecure");
            check(AutofillPick.unsafe(bank, "http://evil.com"), "an https login picked by hand on an http page");
            check(!AutofillPick.unsafe(bank, "https://bank.com") && !AutofillPick.unsafe(bank, "androidapp://com.bank"), "nothing insecure");
            check(!AutofillPick.unsafe(router, "http://192.168.1.1") && !AutofillPick.unsafe(none, "http://192.168.1.1"), "saved for http, or for no site");
            check(!AutofillPick.unsafe(other, "ftp://other.com"), "not a web page");
            String[] out = new String[2];
            v.saveLogin("http://bank.com", "u-Bank", "typed on http", null, 9, out);
            eq("true", out[1], "a login of its own");
            eq("p", v.get(bank.id).str("pass"), "the https login's password");
        }});

        test("autofill: the curated table and package words only order the picker", new T.Case() { public void run() throws Exception {
            eq("x.com", AppDomains.domain("com.twitter.android"), "X");
            eq("amazon.com", AppDomains.domain("com.amazon.mShop.android.shopping"), "case-insensitive");
            check(AppDomains.domain("com.evil.twitter") == null, "unknown");
            eq(Arrays.asList("twitter"), AppDomains.words("com.twitter.android"), "words");
            eq(Arrays.asList("example", "shop"), AppDomains.words("com.example.shop.app"), "generic parts dropped");
            Vault v = new Vault(new Clock("d"));
            add(v, "Bank", "https://bank.com");
            add(v, "My twitter", "https://twitter.com"); // equivalent to x.com, the table's domain for the X app
            add(v, "Alpha");
            add(v, "Linked", "androidapp://com.twitter.android");
            String recent = add(v, "Zed", "https://zed.example");
            String url = "androidapp://com.twitter.android";
            List<Item> r = AutofillPick.rank(v.logins(), url, "com.twitter.android", null);
            eq(Arrays.asList("Linked", "My twitter", "Alpha", "Bank", "Zed"), names(r), "match, app domain, then the rest by name");
            eq(AutofillPick.APP_DOMAIN, AutofillPick.score(r.get(1), url, "com.twitter.android", null), "via the table");
            eq(AutofillPick.OTHER, AutofillPick.score(r.get(2), url, "com.twitter.android", null), "unrelated");
            r = AutofillPick.rank(v.logins(), url, "com.twitter.android", recent);
            eq("Zed", r.get(0).name(), "the login filled a moment ago comes first");
            Vault w = new Vault(new Clock("d"));
            add(w, "Example shop", "https://shop.example.org");
            add(w, "Other");
            eq(AutofillPick.WORD, AutofillPick.score(AutofillPick.rank(w.logins(), "androidapp://com.example.shop", "com.example.shop", null).get(0),
                    "androidapp://com.example.shop", "com.example.shop", null), "package words");
            check(!v.match(url).isEmpty() && v.match(url).size() == 1, "the table never makes a match by itself");
        }});

        test("autofill: native LinkedIn fields allow a picker but require an explicit app link", new T.Case() { public void run() throws Exception {
            String pkg = "com.linkedin.android";
            FormFields.Field user = new FormFields.Field("user"), pass = new FormFields.Field("pass");
            user.hint = "Email or phone";
            user.inputType = 1;
            pass.inputType = 0x81;
            pass.focused = true;
            pass.webDomain = "linkedin.com";
            AutofillTarget.Target app = AutofillTarget.resolve(pkg, false, Arrays.asList(user, pass));
            eq("androidapp://" + pkg, app.url, "native app cannot assert a web origin");
            FormFields.Form form = FormFields.parse(app.fields);
            check(form.username == user && form.password == pass, "both fields detected");
            Vault v = new Vault(new Clock("d"));
            String id = add(v, "Synthetic", "https://linkedin.com");
            check(v.match(app.url).isEmpty(), "no automatic app match");
            eq(AutofillPick.APP_DOMAIN, AutofillPick.score(v.get(id), app.url, pkg, null), "picker suggestion only");
            v.rememberUrl(id, app.url, 10);
            eq(id, v.match(app.url).get(0).id, "linked choice");
            check(v.match("androidapp://com.other.android").isEmpty(), "other apps stay unlinked");
            FormFields.Field search = new FormFields.Field("search");
            search.hint = "Search people";
            search.inputType = 1;
            check(!FormFields.parse(Arrays.asList(search)).fillable(), "no login on a search screen");
        }});

        test("autofill: Remember for <app> links the login, once", new T.Case() { public void run() throws Exception {
            final Vault v = new Vault(new Clock("d"));
            final String id = add(v, "X", "https://x.com");
            List<MapOp> ops = v.rememberUrl(id, "androidapp://com.twitter.android", 5);
            check(!ops.isEmpty(), "ops");
            eq(Arrays.asList("https://x.com", "androidapp://com.twitter.android"), v.get(id).urls(), "appended");
            eq("X", v.match("androidapp://com.twitter.android").get(0).name(), "the next fill matches automatically");
            eq(0, v.rememberUrl(id, "androidapp://com.twitter.android", 6).size(), "already linked: nothing to do");
            eq("p", v.get(id).str("pass"), "the password is untouched");
            check(v.get(id).history().isEmpty(), "no history entry");
            throwsA(Vault.BadInput.class, new T.Case() { public void run() throws Exception { v.rememberUrl("nope", "androidapp://a.b", 7); }}, "no such login");
            throwsA(Vault.BadInput.class, new T.Case() { public void run() throws Exception { v.rememberUrl(id, "", 7); }}, "no url");
        }});

        test("autofill: a multi-step sign-in remembers the login for a few minutes", new T.Case() { public void run() {
            RecentFills.clear();
            RecentFills.record("androidapp://com.twitter.android", "abc", 1000);
            eq("abc", RecentFills.recent("androidapp://com.twitter.android", 1000 + 60_000), "a minute later");
            check(RecentFills.recent("androidapp://com.other", 2000) == null, "another app");
            check(RecentFills.recent("androidapp://com.twitter.android", 1000 + RecentFills.WINDOW_MS + 1) == null, "too late");
            RecentFills.record("androidapp://com.twitter.android", "def", 5000);
            RecentFills.record("androidapp://com.twitter.android", "old", 4000);
            eq("def", RecentFills.recent("androidapp://com.twitter.android", 6000), "an older event does not replace a newer one");
            RecentFills.clear();
            check(RecentFills.recent("androidapp://com.twitter.android", 6000) == null, "cleared on lock");
        }});

        test("autofill: X's first step (phone, email, or username) is a username field", new T.Case() { public void run() {
            FormFields.Field u = new FormFields.Field("u");
            u.inputType = 0x01;
            u.hint = "Phone, email, or username";
            eq(FormFields.Kind.USERNAME, FormFields.classify(u), "username step");
            FormFields.Form f = FormFields.parse(Arrays.asList(u));
            check(f.username == u && f.password == null && f.fillable(), "a username-only screen");
            FormFields.Field ph = new FormFields.Field("ph");
            ph.inputType = 0x01;
            ph.hint = "Phone number";
            eq(FormFields.Kind.NONE, FormFields.classify(ph), "a phone field alone is not a username");
        }});
    }
}
