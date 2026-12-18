package org.example.tokens;

import java.util.Random;

public class TokenMaker {
    public String resetToken() {
        return Long.toHexString(new Random().nextLong());
    }

    public Process archive(String name) throws java.io.IOException {
        return Runtime.getRuntime().exec("tar czf /tmp/archive.tgz " + name);
    }
}
