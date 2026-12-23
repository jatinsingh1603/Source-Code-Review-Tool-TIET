import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import org.apache.http.conn.ssl.NoopHostnameVerifier;

class Sample {
    Object case0(HttpsURLConnection connection) throws Exception {
        // ruleid: java.crypto.tls-verify-disabled
        connection.setHostnameVerifier((host, session) -> true);
        return null;
    }

    Object case1() throws Exception {
        // ruleid: java.crypto.tls-verify-disabled
        return NoopHostnameVerifier.INSTANCE;
    }

    Object case2(HttpsURLConnection connection, HostnameVerifier verifier) throws Exception {
        // ok: java.crypto.tls-verify-disabled
        connection.setHostnameVerifier(verifier);
        return null;
    }
}
