package com.helio.fixture;

import android.app.Activity;
import android.os.Bundle;
import android.widget.LinearLayout;
import android.widget.TextView;

/** A permission-protected exported activity used as the denial control. */
public class ProtectedActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout layout = new LinearLayout(this);
        TextView text = new TextView(this);
        text.setText("protected fixture activity");
        layout.addView(text);
        setContentView(layout);
    }
}
