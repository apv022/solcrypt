import org.bouncycastle.crypto.signers.BIP340Signer;
import java.io.DataInputStream;

// Standalone test server verifier. No vault or private key access.
public class CheckUpload {
    public static void main(String[] args) throws Exception {
        DataInputStream input = new DataInputStream(System.in);
        byte[] pub = new byte[32], id = new byte[32], sig = new byte[64];
        input.readFully(pub);
        input.readFully(id);
        input.readFully(sig);
        BIP340Signer verifier = new BIP340Signer();
        verifier.init(false, BIP340Signer.decodePublicKey(pub));
        verifier.update(id, 0, id.length);
        if (input.read()!=-1 || !verifier.verifySignature(sig)) throw new AssertionError();
    }
}
