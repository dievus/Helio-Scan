package com.helio.fixture;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

public class ExportedReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        String value = intent == null ? "" : String.valueOf(intent.getStringExtra("value"));
        Log.i("HelioFixture", "ExportedReceiver received " + value);
        context.getSharedPreferences(FixtureData.PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString("last_broadcast", value)
                .commit();
    }
}
