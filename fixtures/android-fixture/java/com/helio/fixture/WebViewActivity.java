package com.helio.fixture;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.LinearLayout;

public class WebViewActivity extends Activity {
    public class Bridge {
        @JavascriptInterface
        public String getSecret() {
            return FixtureData.TOKEN;
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout layout = new LinearLayout(this);
        WebView web = new WebView(this);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(true);
        settings.setAllowContentAccess(true);
        settings.setAllowUniversalAccessFromFileURLs(true);
        settings.setJavaScriptCanOpenWindowsAutomatically(true);
        WebView.setWebContentsDebuggingEnabled(true);
        web.addJavascriptInterface(new Bridge(), "fixtureBridge");
        web.setWebViewClient(new WebViewClient());
        layout.addView(web);
        setContentView(layout);

        Intent intent = getIntent();
        Uri data = intent == null ? null : intent.getData();
        String url = intent == null ? null : intent.getStringExtra("url");
        if (url == null && data != null) url = data.getQueryParameter("url");
        if (url == null) {
            url = "data:text/html,<html><body><script>document.title=fixtureBridge.getSecret()</script>fixture</body></html>";
        }
        web.loadUrl(url);
    }
}
