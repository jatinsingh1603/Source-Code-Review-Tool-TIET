import java.security.SecureRandom;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;

class Sample {
    Object case0() throws Exception {
        // ruleid: java.crypto.static-iv
        return new IvParameterSpec("0000000000000000".getBytes());
    }

    Object case1() throws Exception {
        // ruleid: java.crypto.static-iv
        return new GCMParameterSpec(128, new byte[12]);
    }

    Object case2() throws Exception {
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        // ok: java.crypto.static-iv
        return new GCMParameterSpec(128, nonce);
    }
}
