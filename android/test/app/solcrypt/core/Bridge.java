package app.solcrypt.core;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * The real pairing code (RemoteLink, RemoteSession, RelaySocket, Market) without the Android
 * screens, driven by lines on stdin, so a real page can be run against it on one machine. It
 * makes its own throwaway vault and identity and takes relays on 127.0.0.1 only. Test only.
 *
 *   key <hex>    use this throwaway key            open <nostrconnect link>
 *   yes <n> / no <n>   answer a request            lock / unlock      quit
 *
 * Out: one JSON object a line, {"me"}, {"ask": n, "title", "lines", "read"}.
 */
public final class Bridge {
    private static final Session vault = new Session(new Clock("bridge"));
    private static final List<RemoteSession.Ask> asks = new ArrayList<>();
    private static RemoteSession s;
    private static final List<RelaySocket> relays = Collections.synchronizedList(new ArrayList<RelaySocket>());

    private static long now() { return System.currentTimeMillis() / 1000; }

    private static synchronized void out(Object... kv) { System.out.println(Json.write(Json.map(kv))); System.out.flush(); }

    private static void send(String m) { if (m != null) synchronized (relays) { for (RelaySocket r : relays) try { r.send(m); } catch (Exception e) { out("lost", String.valueOf(e.getMessage())); } } }

    private static synchronized void show() {
        for (RemoteSession.Ask a : s.asks(now())) if (!asks.contains(a)) {
            asks.add(a);
            out("ask", asks.size() - 1, "title", a.review.title, "lines", a.review.lines, "read", a.read);
        }
    }

    public static void main(String[] args) throws Exception {
        vault.setup("only a test vault", 100000);
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String me = null;
        for (String line; (line = in.readLine()) != null; ) {
            String[] w = line.split(" ", 2);
            switch (w[0]) {
                case "key":
                    for (Map<String,Object> b : vault.encrypt(Collections.singletonList(Nostr.wrap(vault, vault.keyCopy(), Crypto.unhex(w[1]))))) vault.addVaultBody(b);
                    me = Crypto.hex(Nostr.pub(Crypto.unhex(w[1])));
                    out("me", me);
                    break;
                case "open":
                    s = RemoteSession.pair(RemoteLink.parse(w[1], true), me, now());
                    for (String url : s.relays) {
                        final RelaySocket r = RelaySocket.open(url, null);
                        r.send(s.subscribe(now()));
                        relays.add(r);
                        Thread t = new Thread(new Runnable() { public void run() {
                            try { while (true) { for (String m : s.hear(r.read(), vault, now())) send(m); show(); } } catch (Exception e) { relays.remove(r); }
                        } });
                        t.setDaemon(true);
                        t.start();
                    }
                    Thread greet = new Thread(new Runnable() { public void run() { // until the page has spoken, like Remote does
                        try { for (String m; (m = s.hello(now())) != null; Thread.sleep(2000)) send(m); } catch (Exception e) { /* over */ }
                    } });
                    greet.setDaemon(true);
                    greet.start();
                    out("paired", s.title(), "relays", s.relays);
                    break;
                case "yes": send(s.approve(asks.get(Integer.parseInt(w[1])), vault, now())); show(); break;
                case "no": send(s.deny(asks.get(Integer.parseInt(w[1])), now())); break;
                case "lock": vault.lock(); s.lock(); break;
                case "unlock": vault.unlock("only a test vault"); for (String m : s.work(vault, now())) send(m); show(); break;
                default: return;
            }
        }
    }
}
