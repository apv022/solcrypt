package app.solcrypt.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Decides which URL an autofill request is for. Any app can put any web domain into its own
 * view structure, so a web domain is trusted only from a known browser, recognised by its signing
 * certificate; every other app is
 * {@code androidapp://<package>} and matches only logins saved for that exact package.
 */
public final class AutofillTarget {
    private AutofillTarget() {}

    /**
     * Browsers by package name. The web domain one reports is believed only when its signing
     * certificate is known too ({@link BrowserCerts}); without that, no login is offered as this
     * site's, but the person can still pick one.
     */
    public static final Set<String> BROWSERS = new HashSet<>(Arrays.asList(
            "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary", "org.chromium.chrome",
            "com.google.android.apps.chrome", "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix",
            "org.mozilla.fennec_fdroid", "org.mozilla.focus", "org.mozilla.klar", "us.spotco.fennec_dos", "io.github.forkmaintainers.iceraven",
            "org.torproject.torbrowser", "com.brave.browser", "com.brave.browser_beta", "com.brave.browser_nightly",
            "com.microsoft.emmx", "com.microsoft.emmx.beta", "com.sec.android.app.sbrowser", "com.sec.android.app.sbrowser.beta",
            "com.vivaldi.browser", "com.vivaldi.browser.snapshot", "com.opera.browser", "com.opera.browser.beta", "com.opera.mini.native",
            "com.opera.gx", "com.duckduckgo.mobile.android", "com.kiwibrowser.browser", "org.bromite.bromite", "org.cromite.cromite",
            "com.ecosia.android", "com.yandex.browser", "com.mi.globalbrowser", "com.UCMobile.intl", "mark.via.gp",
            "org.ungoogled.chromium.stable", "app.vanadium.browser", "com.qwant.liberty", "com.stoutner.privacybrowser.standard",
            "com.cookiegames.smartcookie", "acr.browser.lightning", "com.naver.whale", "com.huawei.browser"));

    /** Whether pkg is a browser as far as its name says. */
    public static boolean browser(String pkg) { return BROWSERS.contains(pkg) || BrowserCerts.packages().contains(pkg); }

    /**
     * The URL to match: {@code <scheme>://<webDomain>} when a trusted browser reports a web page
     * (Android 8 does not say the scheme: https is assumed), else {@code androidapp://<package>}.
     * Null when there is no package.
     */
    public static String url(String pkg, boolean trusted, String webDomain, String webScheme) {
        if (pkg == null || pkg.isEmpty()) return null;
        String domain = webDomain == null ? "" : webDomain.trim(), scheme = scheme(webScheme);
        if (trusted && !domain.isEmpty() && (scheme.equals("http") || scheme.equals("https"))) {
            return scheme + "://" + domain.toLowerCase(Locale.ROOT);
        }
        return "androidapp://" + pkg;
    }

    private static String scheme(String s) { return s == null || s.isEmpty() ? "https" : s.toLowerCase(Locale.ROOT); }

    /** What one autofill request is for: the URL to match and the fields that belong to it. */
    public static final class Target {
        /** The URL logins are matched against (null: nothing to do). */
        public final String url;
        /** The fields of that URL's page or frame, in traversal order. */
        public final List<FormFields.Field> fields;

        Target(String url, List<FormFields.Field> fields) {
            this.url = url;
            this.fields = fields;
        }
    }

    /**
     * Picks the URL and the fields of one request. In a trusted browser the web page is that of
     * the focused field's frame (else the first one in the structure, the top page) and only fields
     * of that same frame are kept: a login page can embed an iframe from another site, and that
     * site must never receive (or be offered) the page's credentials, nor the page the frame's.
     * Elsewhere every field belongs to {@code androidapp://<package>}.
     */
    public static Target resolve(String pkg, boolean trusted, List<FormFields.Field> fields) {
        if (pkg == null || pkg.isEmpty()) return new Target(null, new ArrayList<FormFields.Field>());
        if (!trusted) return new Target(url(pkg, false, null, null), new ArrayList<>(fields));
        FormFields.Field pick = null;
        for (FormFields.Field f : fields) {
            if (f.focused && !f.webDomain.trim().isEmpty()) { pick = f; break; }
        }
        if (pick == null) {
            for (FormFields.Field f : fields) {
                if (!f.webDomain.trim().isEmpty()) { pick = f; break; }
            }
        }
        if (pick == null) return new Target(url(pkg, true, null, null), new ArrayList<>(fields)); // the browser's own screens
        String domain = pick.webDomain.trim().toLowerCase(Locale.ROOT);
        List<FormFields.Field> same = new ArrayList<>();
        for (FormFields.Field f : fields) {
            // The scheme too: http://bank.com in https://bank.com's page is not the bank's.
            if (f.webDomain.trim().toLowerCase(Locale.ROOT).equals(domain) && scheme(f.webScheme).equals(scheme(pick.webScheme))) same.add(f);
        }
        return new Target(url(pkg, true, domain, pick.webScheme), same);
    }
}
