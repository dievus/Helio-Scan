package com.helio.fixture;

import android.app.Activity;
import android.content.Intent;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;
import android.view.ViewGroup;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.InputStreamReader;

/**
 * Exported entry point with deliberately unsafe sinks so the fixture can
 * prove that component/deep-link/injection probes actually reach app code.
 */
public class ExportedActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        TextView output = new TextView(this);
        layout.addView(output, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 220));
        WebView web = new WebView(this);
        layout.addView(web);
        setContentView(layout);

        Intent intent = getIntent();
        Uri data = intent == null ? null : intent.getData();
        String query = intent == null ? null : intent.getStringExtra("query");
        String filePath = intent == null ? null : intent.getStringExtra("path");
        String url = intent == null ? null : intent.getStringExtra("url");
        String command = intent == null ? null : intent.getStringExtra("cmd");
        String redirect = intent == null ? null : intent.getStringExtra("redirect");
        if (data != null) {
            String param = data.getQueryParameter("q");
            if (param != null) query = param;
            String link = data.getQueryParameter("url");
            if (link != null) url = link;
            String cmd = data.getQueryParameter("cmd");
            if (cmd != null) command = cmd;
        }

        StringBuilder result = new StringBuilder();
        if (query != null) {
            try {
                SQLiteDatabase db = FixtureData.database(this);
                // Deliberately concatenated selection: a SQL injection fixture.
                Cursor cursor = db.rawQuery("SELECT id, name, token FROM users WHERE name = '" + query + "'", null);
                while (cursor.moveToNext()) {
                    result.append(cursor.getInt(0)).append(":").append(cursor.getString(1)).append(":").append(cursor.getString(2)).append("\n");
                }
                cursor.close();
                db.close();
            } catch (Exception error) {
                Log.e("HelioFixture", "query error: " + error);
                result.append("query error: ").append(error).append("\n");
            }
        }
        if (filePath != null) {
            try {
                FileInputStream in = new FileInputStream(filePath);
                BufferedReader reader = new BufferedReader(new InputStreamReader(in));
                String line;
                while ((line = reader.readLine()) != null) result.append(line).append("\n");
                reader.close();
            } catch (Exception error) {
                Log.e("HelioFixture", "file error: " + error);
            }
        }
        if (command != null) {
            try {
                Process process = Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", command});
                BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()));
                String line;
                while ((line = reader.readLine()) != null) result.append(line).append("\n");
                reader.close();
            } catch (Exception error) {
                Log.e("HelioFixture", "command error: " + error);
            }
        }
        if (redirect != null) {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(redirect)));
            } catch (Exception ignored) {
            }
        }
        if (url != null) {
            WebSettings settings = web.getSettings();
            settings.setJavaScriptEnabled(true);
            settings.setAllowFileAccess(true);
            settings.setAllowUniversalAccessFromFileURLs(true);
            web.loadUrl(url);
        } else if (command == null) {
            // A harmless default so the activity remains visible during probes.
            web.loadData("<html><body>fixture</body></html>", "text/html", "utf-8");
        }
        output.setText(result.length() > 0 ? result.toString() : "exported fixture activity");
        Log.i("HelioFixture", "ExportedActivity result=" + result);
    }
}
