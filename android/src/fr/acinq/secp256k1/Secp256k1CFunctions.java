// JNI declarations adapted from ACINQ secp256k1-kmp 0.26.0 (Apache-2.0).
package fr.acinq.secp256k1;

public final class Secp256k1CFunctions {
    static { System.loadLibrary("secp256k1-jni"); }
    private Secp256k1CFunctions() {}
    public static native long secp256k1_context_create(int flags);
    public static native int secp256k1_ec_seckey_verify(long ctx, byte[] key);
    public static native byte[] secp256k1_ec_pubkey_create(long ctx, byte[] key);
    public static native byte[] secp256k1_schnorrsig_sign(long ctx, byte[] msg, byte[] key, byte[] aux);
    public static native int secp256k1_schnorrsig_verify(long ctx, byte[] sig, byte[] msg, byte[] pub);
}
