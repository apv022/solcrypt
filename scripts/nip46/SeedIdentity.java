package app.solcrypt;

/** Puts a made-up vault with a made-up identity into a fresh install on a throwaway emulator. Same debug certificate only. */
public class SeedIdentity extends android.app.Instrumentation {
    @Override public void onCreate(android.os.Bundle b) { super.onCreate(b); start(); }

    @Override public void onStart() {
        try {
            if (!android.os.Build.FINGERPRINT.contains("generic") && !android.os.Build.HARDWARE.startsWith("ranchu")) throw new AssertionError();
            Trial.seed(getTargetContext(), "DisposableOnly56");
            finish(-1, null);
        } catch (Exception e) { throw new AssertionError(e); }
    }
}
