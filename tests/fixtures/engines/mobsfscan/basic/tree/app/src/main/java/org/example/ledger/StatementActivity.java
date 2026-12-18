package org.example.ledger;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.webkit.WebView;
import java.util.Random;
import javax.crypto.Cipher;

public class StatementActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        WebView view = new WebView(this);
        view.getSettings().setJavaScriptEnabled(true);
        view.getSettings().setAllowFileAccess(true);
        view.loadUrl(getIntent().getStringExtra("page"));
        setContentView(view);
    }

    int statementNumber() {
        return new Random().nextInt(100000);
    }

    byte[] seal(byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        Log.d("ledger", "sealing " + data.length + " bytes");
        return cipher.doFinal(data);
    }
}
