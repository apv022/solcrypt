package app.solcrypt.core;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The signing certificates of the browsers whose reported web domain autofill believes: any app can
 * take a browser's package name where that browser is not installed, but not its certificate.
 * SHA-256 of each release certificate, in lowercase hex, from the list of browsers Google's
 * password manager trusts (https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json) and
 * the community's additions to it (github.com/bitwarden/android, fido2_privileged_community.json).
 * AndroidManifest.xml's queries name the same packages, so Android lets SolCrypt look them up.
 */
public final class BrowserCerts {
    private BrowserCerts() {}

    private static final Map<String, Set<String>> PINS = new HashMap<>();

    private static void pin(String pkg, String... sha256) { PINS.put(pkg, new HashSet<>(Arrays.asList(sha256))); }

    static {
        pin("com.android.chrome",
                "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83");
        pin("com.chrome.beta",
                "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a",
                "da633d34b69e63ae2103b49d53ce052fc5f7f3c53aab94fdc2a208bdfd14249c");
        pin("com.chrome.dev",
                "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a",
                "9044ee5fee4bbc5e21dd44665431c4eb1f1f71a32716a0bc927bcbb39233cabf");
        pin("com.chrome.canary",
                "2019dfa1fb23efbf70c5bcd1443c5beab04f3f2ff4366e9ac1e3457639a24cfc");
        pin("org.chromium.chrome",
                "c6adb8b83c6d4c17d292afde56fd488a51d316ff8f2c11c5410223bff8a7dbb3");
        pin("org.mozilla.firefox",
                "a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04");
        pin("org.mozilla.firefox_beta",
                "a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04");
        pin("org.mozilla.fenix",
                "5004779088e7f988d5bc5cc5f8798febf4f8cd084a1b2a46efd4c8ee4aeaf211");
        pin("org.mozilla.fennec_fdroid",
                "06665358efd8ba05be236a47a12cb0958d7d75dd939d77c2b31f5398537ebdc5");
        pin("org.mozilla.focus",
                "6203a473be36d64ee37f87fa500edbc79eab930610ab9b9fa4ca7d5c1f1b4ffc");
        pin("org.mozilla.klar",
                "6203a473be36d64ee37f87fa500edbc79eab930610ab9b9fa4ca7d5c1f1b4ffc");
        pin("io.github.forkmaintainers.iceraven",
                "9c0d22379f487b70a4f9f8bec0173cf91a1644f08f93385b5b782ce37660ba81");
        pin("com.brave.browser",
                "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac");
        pin("com.brave.browser_beta",
                "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac");
        pin("com.brave.browser_nightly",
                "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac");
        pin("com.microsoft.emmx",
                "01e1999710a82c2749b4d50c445dc85d670b6136089d0a766a73827c82a1eac9");
        pin("com.microsoft.emmx.beta",
                "01e1999710a82c2749b4d50c445dc85d670b6136089d0a766a73827c82a1eac9");
        pin("com.sec.android.app.sbrowser",
                "34df0e7a9f1cf1892e45c056b4973cd81ccf148a4050d11aea4ac5a65f900a42");
        pin("com.sec.android.app.sbrowser.beta",
                "34df0e7a9f1cf1892e45c056b4973cd81ccf148a4050d11aea4ac5a65f900a42");
        pin("com.vivaldi.browser",
                "e8a78544655ba8c09817f732768f5689b1662ec4b2bc5a0bc0ec138d33ca3d1e");
        pin("com.vivaldi.browser.snapshot",
                "e8a78544655ba8c09817f732768f5689b1662ec4b2bc5a0bc0ec138d33ca3d1e");
        pin("com.opera.browser",
                "5d6afbf87f652af04647ada0df634cf22370900b164b09d50bd23aa2cb5285b8");
        pin("com.opera.browser.beta",
                "5d6afbf87f652af04647ada0df634cf22370900b164b09d50bd23aa2cb5285b8");
        pin("com.opera.mini.native",
                "57acbc525f1b2ebd19196cd6f014397cc910fd18841e0ae850febc3e1e593ff2");
        pin("com.duckduckgo.mobile.android",
                "bb7bb31c573c46a1da7fc5c528a6acf432108456feec50810c7f33694eb3d2d4");
        pin("org.cromite.cromite",
                "633fa41d8211d6d0916a819b89668c6de92e64232da67f9d16fd81c3b7e923ff");
        pin("com.yandex.browser",
                "aca405ded8b25cb2e8c6da69425d2b4307d087c1276fc06ad5942731ccc51dba");
        pin("app.vanadium.browser",
                "c6adb8b83c6d4c17d292afde56fd488a51d316ff8f2c11c5410223bff8a7dbb3");
        pin("com.naver.whale",
                "0b8b8523bb4aeffa346e4bdd4fbf7d193450569aa14aaad4adfd94a3f7b227bb");
    }

    /** The packages with a known certificate. */
    public static Set<String> packages() { return Collections.unmodifiableSet(PINS.keySet()); }

    /** Whether pkg, signed with a certificate of this SHA-256, is the browser it says it is. */
    public static boolean trusted(String pkg, byte[] sha256) {
        Set<String> want = PINS.get(pkg);
        if (want == null || sha256 == null) return false;
        StringBuilder hex = new StringBuilder();
        for (byte b : sha256) hex.append(String.format(Locale.ROOT, "%02x", b & 0xff));
        return want.contains(hex.toString());
    }
}
