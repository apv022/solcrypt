package app.solcrypt.core;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Locale;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * A WebSocket client (RFC 6455) just big enough for one Nostr relay, since Android has none and
 * SolCrypt takes no library for it. Text messages only, no extensions, no redirects, no cookies,
 * bounded sizes, and the certificate must match the relay's name. The relay is never trusted:
 * what it carries is signed and encrypted end to end.
 */
public final class RelaySocket implements Closeable {
    private static final int MAX_MESSAGE = 200_000, QUIET_MS = 25_000;

    private final Socket socket;
    private final InputStream in;
    private final OutputStream out;
    private boolean waiting;

    private RelaySocket(Socket socket) throws IOException {
        this.socket = socket;
        in = new BufferedInputStream(socket.getInputStream());
        out = socket.getOutputStream();
    }

    /** Connects and finishes the handshake, or throws. The url was checked by {@link RemoteLink}. */
    public static RelaySocket open(String url, SSLSocketFactory tls) throws IOException {
        URI u = URI.create(url);
        boolean secure = "wss".equals(u.getScheme());
        int port = u.getPort() > 0 ? u.getPort() : 443;
        Socket s = new Socket();
        try {
            s.connect(new InetSocketAddress(u.getHost(), port), 10_000);
            s.setSoTimeout(15_000);
            s.setTcpNoDelay(true);
            if (secure) {
                SSLSocket t = (SSLSocket) tls.createSocket(s, u.getHost(), port, true);
                s = t;
                SSLParameters p = t.getSSLParameters();
                p.setEndpointIdentificationAlgorithm("HTTPS"); // a bare SSLSocket checks no name by itself
                t.setSSLParameters(p);
                t.startHandshake();
            }
            RelaySocket r = new RelaySocket(s);
            r.upgrade(u, port);
            s.setSoTimeout(QUIET_MS);
            return r;
        } catch (IOException | RuntimeException e) {
            try { s.close(); } catch (IOException ignored) { /* already failing */ }
            throw e;
        }
    }

    private void upgrade(URI u, int port) throws IOException {
        String key = Crypto.b64(Crypto.random(16));
        String path = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
        out.write(("GET " + path + " HTTP/1.1\r\nHost: " + u.getHost() + (port == 443 ? "" : ":" + port)
                + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key
                + "\r\nSec-WebSocket-Version: 13\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        out.flush();
        String accept = null;
        for (int lines = 0; ; lines++) {
            String line = line();
            if (lines == 0) {
                if (!line.startsWith("HTTP/1.1 101")) throw new IOException("relay refused");
            } else if (line.isEmpty()) break;
            else if (lines > 60) throw new IOException("relay refused");
            else if (line.toLowerCase(Locale.ROOT).startsWith("sec-websocket-accept:")) accept = line.substring(21).trim();
        }
        try {
            byte[] want = MessageDigest.getInstance("SHA-1").digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII));
            if (!Crypto.b64(want).equals(accept)) throw new IOException("relay refused");
        } catch (GeneralSecurityException e) {
            throw new IOException("no SHA-1");
        }
    }

    private String line() throws IOException {
        StringBuilder b = new StringBuilder();
        for (int c; (c = in.read()) != '\n'; ) {
            if (c < 0 || b.length() > 8000) throw new IOException("relay refused");
            if (c != '\r') b.append((char) c);
        }
        return b.toString();
    }

    /** Sends one text message. Any thread. */
    public void send(String text) throws IOException { frame(1, text.getBytes(StandardCharsets.UTF_8)); }

    private synchronized void frame(int op, byte[] data) throws IOException {
        byte[] mask = Crypto.random(4);
        ByteArrayOutputStream b = new ByteArrayOutputStream(data.length + 14);
        b.write(0x80 | op);
        if (data.length < 126) b.write(0x80 | data.length);
        else if (data.length < 65536) { b.write(0x80 | 126); b.write(data.length >> 8); b.write(data.length); }
        else { b.write(0x80 | 127); for (int i = 7; i >= 0; i--) b.write((int) ((long) data.length >>> (8 * i))); }
        b.write(mask, 0, 4);
        for (int i = 0; i < data.length; i++) b.write(data[i] ^ mask[i & 3]);
        out.write(b.toByteArray());
        out.flush();
    }

    /**
     * The next text message. Blocks; a relay that stays silent is pinged, and one that doesn't
     * answer that either is a dead connection (IOException). One reading thread only.
     */
    public String read() throws IOException {
        ByteArrayOutputStream message = new ByteArrayOutputStream();
        boolean started = false;
        while (true) {
            int first;
            try {
                first = in.read();
            } catch (java.net.SocketTimeoutException quiet) {
                if (waiting) throw new IOException("relay went silent");
                waiting = true;
                frame(9, new byte[0]);
                continue;
            }
            if (first < 0) throw new IOException("closed");
            waiting = false;
            int second = need();
            if ((first & 0x70) != 0 || (second & 0x80) != 0) throw new IOException("bad frame");
            long len = second & 127;
            if (len == 126) len = need() << 8 | need();
            else if (len == 127) { len = 0; for (int i = 0; i < 8; i++) len = len << 8 | need(); }
            int op = first & 15;
            if (len < 0 || len + message.size() > MAX_MESSAGE || op > 7 && len > 125) throw new IOException("too long");
            byte[] data = new byte[(int) len];
            for (int off = 0; off < data.length; ) {
                int n = in.read(data, off, data.length - off);
                if (n < 0) throw new IOException("closed");
                off += n;
            }
            if (op == 8) throw new IOException("closed");
            if (op == 9) { frame(10, data); continue; }
            if (op == 10) continue;
            if (op != (started ? 0 : 1)) throw new IOException("bad frame");
            started = true;
            message.write(data, 0, data.length);
            if ((first & 0x80) != 0) return new String(message.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private int need() throws IOException {
        int b = in.read();
        if (b < 0) throw new IOException("closed");
        return b;
    }

    /** Ends the connection; a blocked {@link #read} throws. */
    @Override public void close() {
        try { socket.close(); } catch (IOException ignored) { /* nothing left to do */ }
    }
}
