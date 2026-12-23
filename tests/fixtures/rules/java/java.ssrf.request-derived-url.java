import java.net.URI;
import java.net.URL;
import org.springframework.web.client.RestTemplate;

class Sample {
    Object case0(String address) throws Exception {
        // ruleid: java.ssrf.request-derived-url
        return new URL(address).openStream();
    }

    Object case1(RestTemplate client, String host) throws Exception {
        // ruleid: java.ssrf.request-derived-url
        return client.getForObject("https://" + host + "/status", String.class);
    }

    Object case2(String address) throws Exception {
        // ruleid: java.ssrf.request-derived-url
        return URI.create(address);
    }

    Object case3() throws Exception {
        // ok: java.ssrf.request-derived-url
        return new URL("https://api.example.com/status").openStream();
    }

    Object case4(RestTemplate client, long id) throws Exception {
        // ok: java.ssrf.request-derived-url
        return client.getForObject("https://api.example.com/orders/" + id, String.class);
    }
}
