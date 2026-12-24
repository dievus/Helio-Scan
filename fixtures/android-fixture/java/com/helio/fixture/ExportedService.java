package com.helio.fixture;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.util.Log;

public class ExportedService extends Service {
    private final IBinder binder = new Binder();

    @Override
    public IBinder onBind(Intent intent) {
        Log.i("HelioFixture", "ExportedService bound by " + (intent == null ? "null" : intent.getPackage()));
        return binder;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        Log.i("HelioFixture", "ExportedService started");
        return START_NOT_STICKY;
    }
}
