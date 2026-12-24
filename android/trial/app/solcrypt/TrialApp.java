package app.solcrypt;

/** Makes the made-up vault the first time the trial copy starts. */
public final class TrialApp extends RaypassApp {
    @Override public void onCreate() {
        try { Trial.seed(this, Trial.PASSWORD); } catch (Exception e) { throw new IllegalStateException(e); }
        super.onCreate();
    }
}
