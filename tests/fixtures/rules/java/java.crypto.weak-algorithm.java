import java.security.MessageDigest;
import javax.crypto.Cipher;

class Sample {
    Object case0() throws Exception {
        // ruleid: java.crypto.weak-algorithm
        return MessageDigest.getInstance("MD5");
    }

    Object case1() throws Exception {
        // ruleid: java.crypto.weak-algorithm
        return MessageDigest.getInstance("SHA-1");
    }

    Object case2() throws Exception {
        // ruleid: java.crypto.weak-algorithm
        return Cipher.getInstance("DES/CBC/PKCS5Padding");
    }

    Object case3() throws Exception {
        // ruleid: java.crypto.weak-algorithm
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }

    Object case4() throws Exception {
        // ruleid: java.crypto.weak-algorithm
        return Cipher.getInstance("AES");
    }

    Object case5() throws Exception {
        // ok: java.crypto.weak-algorithm
        return MessageDigest.getInstance("SHA-256");
    }

    Object case6() throws Exception {
        // ok: java.crypto.weak-algorithm
        return Cipher.getInstance("AES/GCM/NoPadding");
    }
}
