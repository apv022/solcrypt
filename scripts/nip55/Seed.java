package app.solcrypt;

// Same disposable debug certificate as the target. Seed a fresh offline cache,
// never an identity. No test component or shortcut in the production APK.
public class Seed extends android.app.Instrumentation {
    @Override public void onCreate(android.os.Bundle b) {
        super.onCreate(b);
        start();
    }
    @Override public void onStart() {
        try {
            if (!android.os.Build.FINGERPRINT.contains("generic") && !android.os.Build.HARDWARE.startsWith("ranchu"))
                throw new AssertionError();
            Store s = new Store(getTargetContext().getFilesDir());
            if (!s.loadOutbox().isEmpty() || !s.load(Store.KEYS).isEmpty()) throw new AssertionError();
            s.enqueue(new Store.Pending(java.util.UUID.randomUUID().toString(), Store.KEYS,
                new app.solcrypt.core.Session(new app.solcrypt.core.Clock("dummy")).setup("DisposableOnly56", 600000)));
            finish(-1, null);
        } catch (Exception e) {throw new AssertionError(e);}
    }
}
