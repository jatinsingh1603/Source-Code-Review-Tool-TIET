class Sample {
    Object case0(String host) throws Exception {
        // ruleid: java.injection.os-command
        return Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    Object case1(String command) throws Exception {
        // ruleid: java.injection.os-command
        return Runtime.getRuntime().exec(command);
    }

    Object case2(String host) throws Exception {
        // ruleid: java.injection.os-command
        return new ProcessBuilder("sh", "-c", "ping -c 1 " + host).start();
    }

    Object case3(String host) throws Exception {
        // ruleid: java.injection.os-command
        String[] command = new String[]{"/bin/sh", "-c", "ping -c 1 " + host};
        return null;
    }

    Object case4() throws Exception {
        // ok: java.injection.os-command
        return Runtime.getRuntime().exec("uptime");
    }

    Object case5(String host) throws Exception {
        // ok: java.injection.os-command
        return new ProcessBuilder("ping", "-c", "1", host).start();
    }

    Object case6(java.util.regex.Pattern pattern, String text) throws Exception {
        // ok: java.injection.os-command
        return pattern.matcher(text).matches();
    }

    Object case7(Runtime runtime, String command) throws Exception {
        // ruleid: java.injection.os-command
        runtime.exec(command);
        return null;
    }

    Object case8(String host) throws Exception {
        StringBuilder command = new StringBuilder("ping ");
        command.append(host);
        // ruleid: java.injection.os-command
        Runtime.getRuntime().exec(command.toString());
        return null;
    }

    Object case9(Runtime runtime, String command) throws Exception {
        // ok: java.injection.os-command
        runtime.exec("uptime");
        return null;
    }
}
