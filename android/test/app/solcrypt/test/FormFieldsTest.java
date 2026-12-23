package app.solcrypt.test;

import static app.solcrypt.test.T.*;

import app.solcrypt.core.AutofillTarget;
import app.solcrypt.core.FormFields;
import app.solcrypt.core.FormFields.Field;
import app.solcrypt.core.FormFields.Kind;

import java.util.Arrays;

/** Autofill heuristics, independent of AssistStructure. */
final class FormFieldsTest {
    static Field f(String name) { return new Field(name); }

    static void register() {
        test("autofill: explicit hints win", new T.Case() { public void run() {
            Field u = f("u"), p = f("p");
            u.hints = new String[]{"username"};
            p.hints = new String[]{"password"};
            u.idEntry = "password_box"; // misleading id: the hint decides
            eq(Kind.USERNAME, FormFields.classify(u), "username hint");
            eq(Kind.PASSWORD, FormFields.classify(p), "password hint");
            Field n = f("n");
            n.hints = new String[]{"newPassword"};
            eq(Kind.NEW_PASSWORD, FormFields.classify(n), "new password");
            Field o = f("o");
            o.hints = new String[]{"smsOTPCode"};
            eq(Kind.OTP, FormFields.classify(o), "otp");
        }});
        test("autofill: inputType password variations", new T.Case() { public void run() {
            Field p = f("p");
            p.inputType = 0x81; // TEXT | TEXT_VARIATION_PASSWORD
            eq(Kind.PASSWORD, FormFields.classify(p), "text password");
            p.inputType = 0xe1;
            eq(Kind.PASSWORD, FormFields.classify(p), "web password");
            p.inputType = 0x12;
            eq(Kind.PASSWORD, FormFields.classify(p), "number password (PIN)");
            Field e = f("e");
            e.inputType = 0x21;
            eq(Kind.USERNAME, FormFields.classify(e), "email address");
        }});
        test("autofill: HTML attributes from browsers", new T.Case() { public void run() {
            Field a = f("a"), b = f("b"), c = f("c");
            a.htmlType = "email";
            b.htmlType = "password";
            c.htmlAutocomplete = "one-time-code";
            eq(Kind.USERNAME, FormFields.classify(a), "email input");
            eq(Kind.PASSWORD, FormFields.classify(b), "password input");
            eq(Kind.OTP, FormFields.classify(c), "otp input");
            Field h = f("h");
            h.htmlType = "hidden";
            h.htmlName = "password";
            eq(Kind.NONE, FormFields.classify(h), "hidden inputs are never filled");
        }});
        test("autofill: id and hint words", new T.Case() { public void run() {
            Field u = f("u"), p = f("p"), s = f("s");
            u.idEntry = "et_login_name";
            u.inputType = 1;
            p.hint = "Mot de passe";
            p.inputType = 1;
            s.idEntry = "search_src_text";
            s.inputType = 1;
            eq(Kind.USERNAME, FormFields.classify(u), "login id");
            eq(Kind.PASSWORD, FormFields.classify(p), "french hint");
            eq(Kind.NONE, FormFields.classify(s), "search box");
        }});
        test("autofill: the page's scheme counts, and only web pages do", new T.Case() { public void run() {
            Field user = f("user"), pass = f("pass"), plain = f("plain");
            user.webDomain = pass.webDomain = plain.webDomain = "bank.com";
            user.webScheme = pass.webScheme = "https";
            plain.webScheme = "http"; // an insecure frame of the same host
            pass.focused = true;
            AutofillTarget.Target t = AutofillTarget.resolve("com.android.chrome", true, Arrays.asList(user, plain, pass));
            eq("https://bank.com", t.url, "url");
            eq(2, t.fields.size(), "the http frame's field is left out");
            for (String s : new String[]{"file", "data", "chrome-extension", "about"}) {
                user.webScheme = s;
                eq("androidapp://com.android.chrome", AutofillTarget.resolve("com.android.chrome", true, Arrays.asList(user)).url, s + " is no web page");
            }
            user.webScheme = null; // Android 8 does not say
            eq("https://bank.com", AutofillTarget.resolve("com.android.chrome", true, Arrays.asList(user)).url, "no scheme");
        }});
        test("autofill: a browser is known by its certificate", new T.Case() { public void run() {
            byte[] chrome = new byte[32];
            String hex = "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83";
            for (int i = 0; i < 32; i++) chrome[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
            check(app.solcrypt.core.BrowserCerts.trusted("com.android.chrome", chrome), "Chrome");
            check(!app.solcrypt.core.BrowserCerts.trusted("org.mozilla.firefox", chrome), "Chrome's certificate is not Firefox's");
            chrome[31]++;
            check(!app.solcrypt.core.BrowserCerts.trusted("com.android.chrome", chrome), "another certificate");
            check(!app.solcrypt.core.BrowserCerts.trusted("com.android.chrome", null), "none");
            check(!app.solcrypt.core.BrowserCerts.trusted("com.ecosia.android", chrome), "a browser with no known certificate");
            check(AutofillTarget.browser("com.ecosia.android") && AutofillTarget.browser("app.vanadium.browser") && !AutofillTarget.browser("com.evil.app"), "browsers by name");
            for (String p : app.solcrypt.core.BrowserCerts.packages()) check(AutofillTarget.BROWSERS.contains(p), p + " is a browser");
            Field user = f("user");
            user.webDomain = "bank.com";
            eq("androidapp://com.android.chrome", AutofillTarget.resolve("com.android.chrome", false, Arrays.asList(user)).url, "Chrome's name alone");
        }});
        test("autofill: form parse picks the username before the password", new T.Case() { public void run() {
            Field search = f("search"), user = f("user"), pass = f("pass"), remember = f("remember");
            search.idEntry = "search";
            search.inputType = 1;
            user.inputType = 1; // a plain text field with no clue at all
            pass.inputType = 0x81;
            remember.editable = false;
            FormFields.Form form = FormFields.parse(Arrays.asList(search, user, pass, remember));
            eq("user", form.username.id, "nearest text field before the password");
            eq("pass", form.password.id, "password");
            check(form.otp == null && form.newPassword == null, "nothing else");
        }});
        test("autofill: sign-up form keeps new and confirm passwords", new T.Case() { public void run() {
            Field e = f("e"), p1 = f("p1"), p2 = f("p2");
            e.htmlType = "email";
            p1.htmlAutocomplete = "new-password";
            p2.htmlType = "password";
            p2.htmlName = "confirm_password";
            FormFields.Form form = FormFields.parse(Arrays.asList(e, p1, p2));
            eq("e", form.username.id, "user");
            eq("p1", form.password.id, "first password");
            eq("p2", form.newPassword.id, "confirm");
        }});
        test("autofill: username-only first step and no-login screens", new T.Case() { public void run() {
            Field u = f("u");
            u.hints = new String[]{"emailAddress"};
            FormFields.Form form = FormFields.parse(Arrays.asList(u));
            eq("u", form.username.id, "identifier step");
            Field t = f("t");
            t.inputType = 1;
            check(!FormFields.parse(Arrays.asList(t)).fillable(), "a lone text box is not a login");
        }});
        test("autofill: a code box that is a numberPassword is the OTP, not the password", new T.Case() { public void run() {
            Field o = f("o");
            o.inputType = 0x12; // NUMBER | NUMBER_VARIATION_PASSWORD
            o.idEntry = "otp_input";
            eq(Kind.OTP, FormFields.classify(o), "otp by its id");
            FormFields.Form form = FormFields.parse(Arrays.asList(o));
            check(form.fillable() && form.otp == o && form.password == null, "an OTP-only step is fillable");
            eq(1, form.all().size(), "its field is in all()");
        }});
        test("autofill: browsers keep only the focused frame's fields", new T.Case() { public void run() {
            Field user = f("user"), pass = f("pass"), evil = f("evil");
            user.webDomain = pass.webDomain = "bank.example";
            user.inputType = 0x21;
            pass.inputType = 0x81;
            evil.webDomain = "ads.example"; // a cross-site iframe on the same page
            evil.inputType = 0x81;
            AutofillTarget.Target t = AutofillTarget.resolve("com.android.chrome", true, Arrays.asList(user, evil, pass));
            eq("https://bank.example", t.url, "the top page");
            eq(Arrays.asList(user, pass), t.fields, "the iframe's field is dropped");
            evil.focused = true;
            t = AutofillTarget.resolve("com.android.chrome", true, Arrays.asList(user, evil, pass));
            eq("https://ads.example", t.url, "the focused frame decides");
            eq(Arrays.asList(evil), t.fields, "and only its fields are filled");
            t = AutofillTarget.resolve("com.evil.app", false, Arrays.asList(user, evil, pass));
            eq("androidapp://com.evil.app", t.url, "apps are never believed about domains");
            eq(3, t.fields.size(), "an app's fields are its own");
            Field urlBar = f("bar"); // a browser's own screen: no web domain anywhere
            eq("androidapp://com.android.chrome", AutofillTarget.resolve("com.android.chrome", true, Arrays.asList(urlBar)).url, "browser UI");
            check(AutofillTarget.resolve(null, false, Arrays.asList(user)).url == null, "no package");
        }});
    }
}
