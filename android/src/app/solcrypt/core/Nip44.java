package app.solcrypt.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.engines.ChaCha7539Engine;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.crypto.signers.BIP340Signer;
import org.bouncycastle.math.ec.ECPoint;

/**
 * NIP-44 version 2: secp256k1 ECDH, HKDF-SHA256, ChaCha20, HMAC-SHA256 and padded lengths. The same
 * format as the desktop signer's go-nostr/nip44; both check testdata/nip44.json. Any malformed
 * input is one exception with no detail, so nothing about a ciphertext leaks through an error.
 */
public final class Nip44 {
    private Nip44() {}

    /** Longest text the format can carry, in UTF-8 bytes. */
    public static final int MAX = 65535;

    /** The key two parties share. The caller wipes it. */
    public static byte[] key(byte[] secret, String peer) throws GeneralSecurityException {
        if (!peer.matches("[0-9a-f]{64}")) throw new GeneralSecurityException();
        org.bouncycastle.crypto.params.ECPrivateKeyParameters k = Nostr.privateKey(secret);
        try {
            ECPublicKeyParameters q = BIP340Signer.decodePublicKey(Crypto.unhex(peer));
            if (q == null) throw new GeneralSecurityException();
            ECPoint shared = q.getQ().multiply(k.getD()).normalize();
            if (shared.isInfinity()) throw new GeneralSecurityException();
            byte[] x = shared.getAffineXCoord().getEncoded();
            try {
                return mac("nip44-v2".getBytes(StandardCharsets.UTF_8), x);
            } finally {
                Crypto.wipe(x);
            }
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new GeneralSecurityException();
        } finally {
            k.destroy();
        }
    }

    private static byte[] mac(byte[] key, byte[]... parts) throws GeneralSecurityException {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(key, "HmacSHA256"));
        for (byte[] p : parts) m.update(p);
        return m.doFinal();
    }

    /** HKDF-expand of the message nonce: cipher key (32), cipher nonce (12), MAC key (32). */
    private static byte[] expand(byte[] key, byte[] nonce) throws GeneralSecurityException {
        byte[] a = mac(key, nonce, new byte[]{1});
        byte[] b = mac(key, a, nonce, new byte[]{2});
        byte[] c = mac(key, b, nonce, new byte[]{3});
        byte[] out = Arrays.copyOf(a, 76);
        System.arraycopy(b, 0, out, 32, 32);
        System.arraycopy(c, 0, out, 64, 12);
        Crypto.wipe(a);
        Crypto.wipe(b);
        Crypto.wipe(c);
        return out;
    }

    private static byte[] stream(byte[] keys, byte[] in) {
        ChaCha7539Engine e = new ChaCha7539Engine();
        e.init(true, new ParametersWithIV(new KeyParameter(keys, 0, 32), keys, 32, 12));
        byte[] out = new byte[in.length];
        e.processBytes(in, 0, in.length, out, 0);
        e.reset();
        return out;
    }

    static int padded(int n) {
        if (n <= 32) return 32;
        int chunk = Math.max(32, Integer.highestOneBit(n - 1) * 2 / 8);
        return chunk * ((n - 1) / chunk + 1);
    }

    /** Encrypts under a fresh random nonce. */
    public static String encrypt(String text, byte[] key) throws GeneralSecurityException {
        return encrypt(text, key, Crypto.random(32));
    }

    static String encrypt(String text, byte[] key, byte[] nonce) throws GeneralSecurityException {
        byte[] plain = text.getBytes(StandardCharsets.UTF_8);
        if (plain.length < 1 || plain.length > MAX) throw new GeneralSecurityException();
        byte[] box = new byte[2 + padded(plain.length)];
        box[0] = (byte) (plain.length >> 8);
        box[1] = (byte) plain.length;
        System.arraycopy(plain, 0, box, 2, plain.length);
        byte[] keys = expand(key, nonce), macKey = Arrays.copyOfRange(keys, 44, 76);
        try {
            byte[] c = stream(keys, box);
            byte[] tag = mac(macKey, nonce, c);
            byte[] out = new byte[1 + 32 + c.length + 32];
            out[0] = 2;
            System.arraycopy(nonce, 0, out, 1, 32);
            System.arraycopy(c, 0, out, 33, c.length);
            System.arraycopy(tag, 0, out, 33 + c.length, 32);
            return Base64.getEncoder().encodeToString(out);
        } finally {
            Crypto.wipe(plain);
            Crypto.wipe(box);
            Crypto.wipe(keys);
            Crypto.wipe(macKey);
        }
    }

    /** Checks the MAC before anything is decrypted, then the exact padding. */
    public static String decrypt(String payload, byte[] key) throws GeneralSecurityException {
        if (payload.length() < 132 || payload.length() > 87472) throw new GeneralSecurityException();
        byte[] data;
        try {
            data = Base64.getDecoder().decode(payload);
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException();
        }
        if (data.length < 99 || data[0] != 2) throw new GeneralSecurityException();
        byte[] nonce = Arrays.copyOfRange(data, 1, 33), c = Arrays.copyOfRange(data, 33, data.length - 32);
        byte[] keys = expand(key, nonce), macKey = Arrays.copyOfRange(keys, 44, 76), box = null;
        try {
            if (!Crypto.equal(mac(macKey, nonce, c), Arrays.copyOfRange(data, data.length - 32, data.length)))
                throw new GeneralSecurityException();
            box = stream(keys, c);
            int n = (box[0] & 255) << 8 | box[1] & 255;
            if (n < 1 || box.length != 2 + padded(n)) throw new GeneralSecurityException();
            for (int i = 2 + n; i < box.length; i++) if (box[i] != 0) throw new GeneralSecurityException();
            return StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(box, 2, n)).toString();
        } catch (java.nio.charset.CharacterCodingException e) {
            throw new GeneralSecurityException();
        } finally {
            Crypto.wipe(box);
            Crypto.wipe(keys);
            Crypto.wipe(macKey);
        }
    }
}
