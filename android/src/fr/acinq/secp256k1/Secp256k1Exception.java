package fr.acinq.secp256k1;

/** Exception type expected by ACINQ's JNI code. */
public final class Secp256k1Exception extends RuntimeException {
    public Secp256k1Exception(String ignored) { super("Signer unavailable"); }
}
