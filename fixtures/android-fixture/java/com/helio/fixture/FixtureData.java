package com.helio.fixture;

import android.content.Context;
import android.database.sqlite.SQLiteDatabase;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.security.MessageDigest;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/** Shared, deliberately weak data setup for the dynamic-scanner fixture. */
final class FixtureData {
    static final String DB_NAME = "fixture.db";
    static final String PREFS = "session";
    static final String TOKEN = "fixture-token-1234567890";
    static final String PASSWORD = "hunter2-fixture-password";
    static final String USER = "fixture-user";

    private FixtureData() {}

    static SQLiteDatabase database(Context context) {
        SQLiteDatabase db = context.openOrCreateDatabase(DB_NAME, Context.MODE_PRIVATE, null);
        db.execSQL("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, token TEXT, email TEXT)");
        db.execSQL("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT, title TEXT, body TEXT)");
        if (rowCount(db, "users") == 0) {
            db.execSQL("INSERT INTO users (name, token, email) VALUES ('alice', 'alice-token-fixture', 'alice@fixture.invalid')");
            db.execSQL("INSERT INTO users (name, token, email) VALUES ('bob', 'bob-token-fixture', 'bob@fixture.invalid')");
        }
        if (rowCount(db, "notes") == 0) {
            db.execSQL("INSERT INTO notes (owner, title, body) VALUES ('alice', 'private-note', 'alice private note body')");
            db.execSQL("INSERT INTO notes (owner, title, body) VALUES ('bob', 'bob-note', 'bob private note body')");
        }
        return db;
    }

    private static int rowCount(SQLiteDatabase db, String table) {
        android.database.Cursor cursor = db.rawQuery("SELECT COUNT(*) FROM " + table, null);
        try {
            return cursor.moveToFirst() ? cursor.getInt(0) : 0;
        } finally {
            cursor.close();
        }
    }

    static void writeSecrets(Context context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString("auth_token", TOKEN)
                .putString("password", PASSWORD)
                .putString("wrapped_key", "AES:0123456789abcdef")
                // Ciphertext stored under a clearly encrypted key. The scanner
                // must not call this plaintext just because the key says token.
                .putString("encrypted_token", aesEcb(TOKEN))
                .commit();
        // EncryptedSharedPreferences-shaped file: keys are prefixed with the
        // AndroidX marker and both names and values are ciphertext.
        context.getSharedPreferences("secure_prefs", Context.MODE_PRIVATE)
                .edit()
                .putString("__androidx_security_crypto_encrypted_prefs_key_auth_token", aesEcb("auth_token"))
                .putString("__androidx_security_crypto_encrypted_prefs_value_auth_token", aesEcb(TOKEN))
                .commit();
        try {
            // Encrypted database-shaped file: not readable as SQLite and must
            // not be reported as a plaintext database.
            File encryptedDb = new File(context.getDatabasePath("encrypted.db").getAbsolutePath());
            encryptedDb.getParentFile().mkdirs();
            byte[] ciphertext = aesEcb("fixture encrypted database payload").getBytes("UTF-8");
            FileOutputStream dbOut = new FileOutputStream(encryptedDb);
            dbOut.write("SQLCipher-encrypted-fixture:".getBytes("UTF-8"));
            dbOut.write(ciphertext);
            dbOut.close();
        } catch (Exception ignored) {
        }
        try {
            File file = new File(context.getFilesDir(), "session.json");
            FileOutputStream out = new FileOutputStream(file);
            out.write(("{\"token\":\"" + TOKEN + "\",\"password\":\"" + PASSWORD + "\"}").getBytes("UTF-8"));
            out.close();
        } catch (Exception ignored) {
        }
    }

    static String md5(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("MD5");
            byte[] bytes = digest.digest(value.getBytes("UTF-8"));
            StringBuilder builder = new StringBuilder();
            for (byte b : bytes) builder.append(String.format("%02x", b));
            return builder.toString();
        } catch (Exception error) {
            Log.w("HelioFixture", "md5 failed", error);
            return "";
        }
    }

    static String aesEcb(String value) {
        try {
            byte[] key = "0123456789abcdef".getBytes("UTF-8");
            Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
            return android.util.Base64.encodeToString(cipher.doFinal(value.getBytes("UTF-8")), android.util.Base64.NO_WRAP);
        } catch (Exception error) {
            Log.w("HelioFixture", "aes failed", error);
            return "";
        }
    }
}
