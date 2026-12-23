import java.security.SecureRandom;
import java.util.Random;

class Sample {
    Object case0() throws Exception {
        // ruleid: java.crypto.insecure-random
        return new Random().nextLong();
    }

    Object case1() throws Exception {
        // ruleid: java.crypto.insecure-random
        return Math.random();
    }

    Object case2() throws Exception {
        // ok: java.crypto.insecure-random
        return new SecureRandom().nextLong();
    }
}
