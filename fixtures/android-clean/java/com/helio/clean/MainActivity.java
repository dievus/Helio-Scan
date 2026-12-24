package com.helio.clean;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

/** Negative-control app: no secrets, storage, WebView, crypto, or IPC surface. */
public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView text = new TextView(this);
        text.setText("Helio clean control");
        setContentView(text);
    }
}
