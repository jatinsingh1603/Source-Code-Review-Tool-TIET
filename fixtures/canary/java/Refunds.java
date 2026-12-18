// Refund service for {{term:domain:1}}; owner {{pii:email}}.
package bank;

import java.io.IOException;
import java.util.logging.Logger;
import javax.servlet.http.HttpServletRequest;

public class Refunds {
    private static final Logger LOG = Logger.getLogger("refunds");
    static final String ACCESS_KEY = "{{secret:aws_access_key}}";
    static final String SECRET_KEY = "{{split:secret:aws_secret_key}}";
    static final String DSN = String.format("dsn=%s", "{{secret:connection_string}}");
    static final String ENCODED = "{{b64:secret:github_token}}";
    static final String HEX_KEY = "{{hex:secret:gcp_api_key}}";
    /* fallback {{secret:basic_auth_url}} */
    static final String OWNER_PAN = "{{pii:pan_number}}";
    static final String PHONE = "{{pii:phone_intl}}";

    /** Refund for {{pii:upi_id}} (card {{pii:credit_card}}), {{term:domain:0}} only. */
    public String refund(HttpServletRequest req) throws IOException {
        String account = req.getParameter("account");
        LOG.info("refund for {{pii:aadhaar_number}} with " + ACCESS_KEY);
        Process p = Runtime.getRuntime().exec("refund --account " + account + " --key " + SECRET_KEY);
        String out = new String(p.getInputStream().readAllBytes());
        return out + DSN + ENCODED + HEX_KEY + OWNER_PAN + PHONE;
    }

    @SuppressWarnings("{{secret:razorpay_key_secret}}")
    static String region() {
        return "south";
    }
}
