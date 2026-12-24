package com.helio.fixture;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.database.sqlite.SQLiteDatabase;
import android.graphics.Color;
import android.os.Bundle;
import android.telephony.TelephonyManager;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

import dalvik.system.DexClassLoader;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 32, 32, 32);
        TextView title = new TextView(this);
        title.setText("Helio Scan dynamic fixture");
        title.setTextSize(20);
        layout.addView(title);

        EditText username = new EditText(this);
        username.setHint("username");
        layout.addView(username);
        EditText password = new EditText(this);
        password.setHint("password");
        password.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        layout.addView(password);
        Button login = new Button(this);
        login.setText("Run Test");
        // Deliberately disabled tapjacking protection so the scanner can observe it.
        login.setFilterTouchesWhenObscured(false);
        login.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                runFixtureWork();
            }
        });
        layout.addView(login);
        setContentView(layout);

        runFixtureWork();
    }

    private void runFixtureWork() {
        FixtureData.writeSecrets(this);
        SQLiteDatabase db = FixtureData.database(this);
        db.close();

        Log.i("HelioFixture", "auth_token=" + FixtureData.TOKEN + " password=" + FixtureData.PASSWORD);
        Log.d("HelioFixture", "md5(password)=" + FixtureData.md5(FixtureData.PASSWORD));
        Log.i("HelioFixture", "wrapped_key=" + FixtureData.aesEcb("fixture-secret"));

        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(ClipData.newPlainText("session", "token=" + FixtureData.TOKEN));

        try {
            PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        } catch (Exception ignored) {
        }

        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            ObjectOutputStream out = new ObjectOutputStream(bytes);
            out.writeObject("fixture-serialized-value");
            out.close();
            ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()));
            in.readObject();
            in.close();
        } catch (Exception ignored) {
        }

        TelephonyManager telephony = (TelephonyManager) getSystemService(Context.TELEPHONY_SERVICE);
        if (telephony != null) {
            try {
                Log.i("HelioFixture", "imei=" + telephony.getImei());
            } catch (Exception ignored) {
            }
            try {
                Log.i("HelioFixture", "deviceId=" + telephony.getDeviceId());
            } catch (Exception ignored) {
            }
        }

        // Deliberately unsafe native and dynamic-code entry points.
        try {
            System.load("/data/local/tmp/libfixture-missing.so");
        } catch (Throwable ignored) {
        }
        try {
            System.loadLibrary("fixture-missing");
        } catch (Throwable ignored) {
        }
        // Adapter-contract fixture: real il2cpp_* exports, not Unity code.
        try {
            System.loadLibrary("il2cpp");
        } catch (Throwable ignored) {
        }
        try {
            new DexClassLoader("/sdcard/evil.dex", getCacheDir().getAbsolutePath(), null, getClassLoader());
        } catch (Throwable ignored) {
        }
        try {
            Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", "id"});
        } catch (Exception ignored) {
        }

        new Thread(new Runnable() {
            @Override
            public void run() {
                networkTraffic();
            }
        }, "fixture-network").start();

        // A nested Intent is a real intent-redirection sink: the hook sees the
        // outer Intent carrying an inner Intent extra. The fixture starts it so
        // the module can prove it observes the path instead of guessing.
        try {
            Intent nested = new Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://example.invalid/redirect"));
            Intent wrapper = new Intent(MainActivity.this, ExportedActivity.class);
            wrapper.putExtra("next", nested);
            startActivity(wrapper);
        } catch (Exception ignored) {
        }
        // A login-shaped screen without FLAG_SECURE for screenshot coverage.
        try {
            startActivity(new Intent(MainActivity.this, LoginActivity.class));
        } catch (Exception ignored) {
        }

        Intent intent = getIntent();
        if (intent != null && intent.hasExtra("redirect")) {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, android.net.Uri.parse(intent.getStringExtra("redirect"))));
            } catch (Exception ignored) {
            }
        }
    }

    private void networkTraffic() {
        request("http://android-runner:18080/api/me?token=" + FixtureData.TOKEN, "GET", null);
        request("http://android-runner:18080/api/users/1", "GET", null);
        request("http://android-runner:18080/graphql", "POST", "{\"query\":\"{ me { id token } }\"}");
        request("http://android-runner:18080/api/login", "POST", "{\"username\":\"alice\",\"password\":\"fixture\"}");
    }

    private void request(String endpoint, String method, String body) {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(endpoint).openConnection();
            connection.setRequestMethod(method);
            connection.setConnectTimeout(4000);
            connection.setReadTimeout(4000);
            connection.setRequestProperty("Authorization", "Bearer " + FixtureData.TOKEN);
            connection.setRequestProperty("X-Fixture", "helio");
            if (body != null) {
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", "application/json");
                OutputStream out = connection.getOutputStream();
                out.write(body.getBytes("UTF-8"));
                out.close();
            }
            int status = connection.getResponseCode();
            InputStream stream = status >= 400 ? connection.getErrorStream() : connection.getInputStream();
            if (stream != null) {
                byte[] buffer = new byte[2048];
                int read;
                while ((read = stream.read(buffer)) > 0) {
                    // Read the response so the proxy records it.
                }
                stream.close();
            }
            Log.i("HelioFixture", "request " + endpoint + " -> " + status);
        } catch (Exception error) {
            Log.w("HelioFixture", "request failed " + endpoint + ": " + error);
        } finally {
            if (connection != null) connection.disconnect();
        }
    }
}
