package app.solcrypt.core;

import java.net.URI;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;

/**
 * A NIP-46 {@code nostrconnect://} link: a website's one-time key, the relays it listens on and the
 * secret it must hear back. Whoever wrote the link chose every word in it. The name and address
 * are claims to show, never facts to check anything against, and the permissions it asks for are
 * not read at all: each request is reviewed when it comes.
 */
public final class RemoteLink {
    /** The website's key for this pairing, lowercase hex. */
    public final String client;
    /** One to four relays, as {@code wss://host/path}. */
    public final List<String> relays;
    /** What the link calls itself. */
    public final String name;
    /** The host the link says it comes from, or "". */
    public final String site;
    final String secret;

    private RemoteLink(String client, List<String> relays, String secret, String name, String site) {
        this.client = client;
        this.relays = Collections.unmodifiableList(relays);
        this.secret = secret;
        this.name = name;
        this.site = site;
    }

    // Names only: no port, address literal or user info, so a link cannot point the phone at the
    // person's own network by number. TLS then checks the certificate against that name.
    private static final Pattern RELAY = Pattern.compile(
            "wss://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}(/[a-zA-Z0-9._~/-]{0,100})?");
    private static final Pattern LOCAL = Pattern.compile("ws://127[.]0[.]0[.]1:[0-9]{1,5}");
    private static final Pattern HOST = Pattern.compile("([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}");

    /** Parses a link from outside; anything odd is an IllegalArgumentException. */
    public static RemoteLink parse(String uri) { return parse(uri, false); }

    /** The tests run a relay on this machine. The app never passes true. */
    static RemoteLink parse(String uri, boolean local) {
        if (uri == null || uri.length() > 4096 || !uri.matches("nostrconnect://[0-9a-f]{64}/?[?][\\x21-\\x7e]+") || uri.indexOf('#') >= 0)
            throw new IllegalArgumentException();
        String client = uri.substring(15, 79);
        List<String> relays = new ArrayList<>();
        String secret = null, name = null, url = null;
        for (String pair : uri.substring(uri.indexOf('?') + 1).split("&", 64)) {
            int eq = pair.indexOf('=');
            if (eq < 1) continue;
            String k = pair.substring(0, eq), v;
            try {
                v = URLDecoder.decode(pair.substring(eq + 1), "UTF-8");
            } catch (java.io.UnsupportedEncodingException e) {
                throw new IllegalArgumentException();
            }
            switch (k) {
                case "relay":
                    String r = v.endsWith("/") ? v.substring(0, v.length() - 1) : v;
                    if ((RELAY.matcher(r).matches() || local && LOCAL.matcher(r).matches()) && !relays.contains(r) && relays.size() < 4) relays.add(r);
                    break;
                case "secret":
                    if (secret != null || !v.matches("[\\x21-\\x7e]{8,128}")) throw new IllegalArgumentException();
                    secret = v;
                    break;
                case "name":
                    if (name != null) throw new IllegalArgumentException();
                    name = v;
                    break;
                case "url":
                    if (url != null) throw new IllegalArgumentException();
                    url = v;
                    break;
                default: // perms, image, metadata: never used
            }
        }
        if (relays.isEmpty() || secret == null) throw new IllegalArgumentException();
        return new RemoteLink(client, relays, secret, cleanName(name), host(url));
    }

    static String cleanName(String name) {
        String s = Market.show(name == null ? "" : name, 40).replace("\n", " ").trim();
        return s.isEmpty() ? "A website" : s;
    }

    private static String host(String url) {
        if (url == null || url.length() > 300) return "";
        try {
            URI u = URI.create(url);
            String h = u.getHost();
            return "https".equals(u.getScheme()) && u.getUserInfo() == null && h != null && h.length() <= 100
                    && HOST.matcher(h).matches() ? h : "";
        } catch (IllegalArgumentException e) {
            return "";
        }
    }
}
