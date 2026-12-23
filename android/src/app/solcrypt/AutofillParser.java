package app.solcrypt;

import android.app.assist.AssistStructure;
import android.util.Pair;
import android.view.View;
import android.view.ViewStructure;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillValue;

import app.solcrypt.core.AutofillTarget;
import app.solcrypt.core.BrowserCerts;
import app.solcrypt.core.FormFields;

import java.util.ArrayList;
import java.util.List;

/**
 * Turns an AssistStructure into what {@link FormFields} looks at: every editable text node's
 * autofill id, hints, input type, resource id, hint text, HTML attributes, focus and the web
 * domain of the page or frame it sits in (inherited from the nearest ancestor that reports one),
 * in traversal order; plus the app package. {@link AutofillTarget#resolve} then picks the URL
 * (web domains from known browsers only) and keeps only the fields of that one frame.
 */
final class AutofillParser {
    /** The fields of the chosen page or frame. */
    final List<FormFields.Field> fields;
    final FormFields.Form form;
    final String pkg;
    final String url;
    private final List<FormFields.Field> all = new ArrayList<>();

    /** Whether the app is a browser whose word for the web page is good (its certificate is known). */
    final boolean trusted;

    AutofillParser(android.content.Context c, AssistStructure s) {
        pkg = s.getActivityComponent() == null ? null : s.getActivityComponent().getPackageName();
        for (int i = 0; i < s.getWindowNodeCount(); i++) walk(s.getWindowNodeAt(i).getRootViewNode(), "", "");
        trusted = trusted(c, pkg);
        AutofillTarget.Target t = AutofillTarget.resolve(pkg, trusted, all);
        url = t.url;
        fields = t.fields;
        form = FormFields.parse(fields);
    }

    private static boolean trusted(android.content.Context c, String pkg) {
        if (pkg == null || !BrowserCerts.packages().contains(pkg)) return false;
        try {
            for (android.content.pm.Signature s : signers(c, pkg)) {
                if (BrowserCerts.trusted(pkg, java.security.MessageDigest.getInstance("SHA-256").digest(s.toByteArray()))) return true;
            }
        } catch (android.content.pm.PackageManager.NameNotFoundException | java.security.NoSuchAlgorithmException | RuntimeException e) {
            // Not to be seen: not trusted.
        }
        return false;
    }

    /** The certificates pkg is signed with now and, on Android 9 and later, was before a rotation. */
    @SuppressWarnings("deprecation")
    private static android.content.pm.Signature[] signers(android.content.Context c, String pkg) throws android.content.pm.PackageManager.NameNotFoundException {
        android.content.pm.PackageManager pm = c.getPackageManager();
        android.content.pm.Signature[] s = null;
        if (android.os.Build.VERSION.SDK_INT >= 28) {
            android.content.pm.SigningInfo i = pm.getPackageInfo(pkg, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES).signingInfo;
            // Several signers at once is no browser we know: each would have to be checked.
            if (i != null && !i.hasMultipleSigners()) s = i.getSigningCertificateHistory();
        } else {
            s = pm.getPackageInfo(pkg, android.content.pm.PackageManager.GET_SIGNATURES).signatures;
            if (s != null && s.length != 1) s = null;
        }
        return s == null ? new android.content.pm.Signature[0] : s;
    }

    private void walk(AssistStructure.ViewNode n, String domain, String scheme) {
        if (n == null) return;
        if (n.getWebDomain() != null && !n.getWebDomain().isEmpty()) {
            domain = n.getWebDomain();
            scheme = android.os.Build.VERSION.SDK_INT >= 28 && n.getWebScheme() != null ? n.getWebScheme() : "";
        }
        AutofillId id = n.getAutofillId();
        if (id != null && n.getAutofillType() == View.AUTOFILL_TYPE_TEXT && n.getVisibility() == View.VISIBLE) {
            FormFields.Field f = new FormFields.Field(id);
            f.hints = n.getAutofillHints();
            f.inputType = n.getInputType();
            f.idEntry = n.getIdEntry() == null ? "" : n.getIdEntry();
            f.hint = n.getHint() == null ? "" : n.getHint();
            f.editable = n.isEnabled();
            f.focused = n.isFocused();
            f.webDomain = domain;
            f.webScheme = scheme;
            ViewStructure.HtmlInfo h = n.getHtmlInfo();
            if (h != null) {
                if (!"input".equalsIgnoreCase(h.getTag())) f.editable = false;
                if (h.getAttributes() != null) {
                    for (Pair<String, String> a : h.getAttributes()) {
                        if (a.first == null || a.second == null) continue;
                        switch (a.first.toLowerCase(java.util.Locale.ROOT)) {
                            case "type": f.htmlType = a.second; break;
                            case "name": f.htmlName = a.second; break;
                            case "id": f.htmlId = a.second; break;
                            case "autocomplete": f.htmlAutocomplete = a.second; break;
                            default: break;
                        }
                    }
                }
            }
            AutofillValue v = n.getAutofillValue();
            if (v != null && v.isText()) f.text = v.getTextValue().toString();
            else if (n.getText() != null) f.text = n.getText().toString();
            all.add(f);
        }
        for (int i = 0; i < n.getChildCount(); i++) walk(n.getChildAt(i), domain, scheme);
    }

    /** The ids to save or fill (username first). */
    AutofillId[] ids() {
        List<AutofillId> out = new ArrayList<>();
        for (FormFields.Field f : form.all()) out.add((AutofillId) f.id);
        return out.toArray(new AutofillId[0]);
    }
}
