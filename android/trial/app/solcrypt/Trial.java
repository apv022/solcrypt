package app.solcrypt;

import android.content.Context;

import app.solcrypt.core.Clock;
import app.solcrypt.core.Nostr;
import app.solcrypt.core.Session;

import java.util.Collections;
import java.util.Map;
import java.util.UUID;

/** A made-up vault with one made-up Nostr identity, for trial copies and tests. Never in the real app. */
final class Trial {
    static final String PASSWORD = "freeman";

    private Trial() {}

    static void seed(Context c, String password) throws Exception {
        Store s = new Store(c.getFilesDir());
        if (!s.loadOutbox().isEmpty() || !s.load(Store.KEYS).isEmpty()) return;
        Session v = new Session(new Clock("trial"));
        put(s, Store.KEYS, v.setup(password, 600000));
        for (Map<String, Object> b : v.encrypt(Collections.singletonList(Nostr.create(v)))) put(s, Store.VAULT, b);
    }

    private static void put(Store s, String feed, Map<String, Object> body) throws Exception {
        s.enqueue(new Store.Pending(UUID.randomUUID().toString(), feed, body));
    }
}
