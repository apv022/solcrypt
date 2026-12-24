package app.solcrypt;

import android.app.Activity;
import android.content.Context;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.security.KeyStore;
import java.security.SecureRandom;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

/** An independent per-use Keystore operation. Never receives a vault or signing key. */
final class NostrBio {
    private static final String ALIAS = "solcrypt_nostr_presence";
    private static final String STORE = "AndroidKeyStore";

    private NostrBio() {}

    static boolean supported(Context c) {
        return Build.VERSION.SDK_INT >= 30 && Bio.supported(c);
    }

    static boolean enabled(Context c, String kid) {
        return kid != null && kid.equals(c.getSharedPreferences(ALIAS, 0).getString("vault", null));
    }

    static void disable(Context c) {
        c.getSharedPreferences(ALIAS, 0).edit().clear().apply();
        try {
            KeyStore ks = KeyStore.getInstance(STORE);
            ks.load(null);
            ks.deleteEntry(ALIAS);
        } catch (Exception ignored) { /* The opt-in is also required. */ }
    }

    // Called only after password reauthentication on the private detail screen.
    static void enable(Context c, String kid) throws Exception {
        if (!supported(c)) throw new SecurityException();
        disable(c);
        KeyGenerator gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, STORE);
        gen.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true).build());
        gen.generateKey();
        c.getSharedPreferences(ALIAS, 0).edit().putString("vault", kid).apply();
    }

    interface Result {
        void success(Runnable proof);
        void cancel();
        void password();
    }

    static void ask(Activity a, String kid, String operation, byte[] request, CancellationSignal signal, Result result) {
        if (!enabled(a, kid) || !supported(a)) { result.password(); return; }
        final Mac mac;
        final byte[] nonce = new byte[32];
        try {
            KeyStore ks = KeyStore.getInstance(STORE);
            ks.load(null);
            mac = Mac.getInstance("HmacSHA256");
            mac.init((SecretKey) ks.getKey(ALIAS, null));
            new SecureRandom().nextBytes(nonce);
        } catch (Exception e) {
            disable(a);
            result.password();
            return;
        }
        BiometricPrompt prompt = new BiometricPrompt.Builder(a)
                .setTitle("SolCrypt · Approve once")
                .setSubtitle(operation)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButton("Cancel", a.getMainExecutor(), new android.content.DialogInterface.OnClickListener() {
                    public void onClick(android.content.DialogInterface d, int w) { result.cancel(); }
                })
                .build();
        prompt.authenticate(new BiometricPrompt.CryptoObject(mac), signal, a.getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) {
                        result.success(new Runnable() { public void run() {
                            if (signal.isCanceled() || !enabled(a,kid) || r.getCryptoObject() == null
                                    || r.getCryptoObject().getMac() != mac) throw new SecurityException();
                            // Authentication must actually authorize this exact fresh operation.
                            mac.update(nonce);
                            byte[] proof = mac.doFinal(request);
                            if (proof.length != 32) throw new SecurityException();
                            java.util.Arrays.fill(proof, (byte) 0);
                        }});
                    }

                    @Override public void onAuthenticationError(int code, CharSequence message) {
                        if (code == BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT ||
                                code == BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT ||
                                code == BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE) result.password();
                        else result.cancel();
                    }
                });
    }
}
