package app.solcrypt.test;

/** Runs every test suite on the JDK: {@code android/test.sh}. Exit status 1 on any failure. */
public final class Main {
    public static void main(String[] args) throws Exception {
        String root = args.length > 0 ? args[0] : "..";
        JsonTest.register();
        if (System.getProperty("os.name").equals("Linux")) NostrTest.register(root);
        CryptoTest.register(root);
        CrdtTest.register();
        TotpTest.register();
        UrlMatchTest.register(root);
        VaultTest.register();
        AutofillPickTest.register();
        FormFieldsTest.register();
        SseTest.register();
        PosSetTest.register();
        GeneratorTest.register(root);
        System.exit(T.runAll() == 0 ? 0 : 1);
    }
}
