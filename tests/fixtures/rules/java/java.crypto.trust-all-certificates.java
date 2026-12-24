import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.X509TrustManager;

abstract class TrustEverything implements X509TrustManager {
    @Override
    // ruleid: java.crypto.trust-all-certificates
    public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException {
    }
}

abstract class Delegating implements X509TrustManager {
    private X509TrustManager platform;

    @Override
    // ok: java.crypto.trust-all-certificates
    public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException {
        platform.checkServerTrusted(chain, type);
    }
}

class Remarked implements X509TrustManager {
    // ruleid: java.crypto.trust-all-certificates
    public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException {
        // accept everything for now
        return;
    }
}
