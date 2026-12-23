import javax.crypto.spec.SecretKeySpec;

class Sample {
    Object case0() throws Exception {
        // ruleid: java.crypto.hardcoded-key
        return new SecretKeySpec("sample-key-text!".getBytes(), "AES");
    }

    Object case1(byte[] key) throws Exception {
        // ok: java.crypto.hardcoded-key
        return new SecretKeySpec(key, "AES");
    }
}
