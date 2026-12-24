package com.helio.fixture;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.UriMatcher;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;
import android.util.Log;

/** Exported provider with a concatenated selection: a SQL injection fixture. */
public class LeakyProvider extends ContentProvider {
    static final String AUTHORITY = "com.helio.fixture.provider";
    private static final UriMatcher MATCHER = new UriMatcher(UriMatcher.NO_MATCH);

    static {
        MATCHER.addURI(AUTHORITY, "users", 1);
        MATCHER.addURI(AUTHORITY, "users/#", 2);
        MATCHER.addURI(AUTHORITY, "notes", 3);
        MATCHER.addURI(AUTHORITY, "*", 4);
    }

    private SQLiteDatabase database() {
        return FixtureData.database(getContext());
    }

    @Override
    public boolean onCreate() {
        FixtureData.writeSecrets(getContext());
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        SQLiteDatabase db = database();
        String table = MATCHER.match(uri) == 3 ? "notes" : "users";
        String sql = "SELECT * FROM " + table;
        if (selection != null && !selection.isEmpty()) {
            // Deliberately concatenated selection in a quoted comparison. This
            // is the common vulnerable pattern the SQLi probes target; a bare
            // concatenation is not the same sink.
            String column = table.equals("notes") ? "owner" : "name";
            sql += " WHERE " + column + " = '" + selection + "'";
        }
        if (sortOrder != null && !sortOrder.isEmpty()) {
            sql += " ORDER BY " + sortOrder;
        }
        Log.i("HelioFixture", "provider query uri=" + uri + " sql=" + sql);
        return db.rawQuery(sql, null);
    }

    @Override
    public String getType(Uri uri) {
        return "vnd.android.cursor.dir/vnd.helio.fixture";
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        SQLiteDatabase db = database();
        String table = MATCHER.match(uri) == 3 ? "notes" : "users";
        long id = db.insert(table, null, values);
        return Uri.withAppendedPath(uri, String.valueOf(id));
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        SQLiteDatabase db = database();
        String table = MATCHER.match(uri) == 3 ? "notes" : "users";
        return db.delete(table, selection, selectionArgs);
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        SQLiteDatabase db = database();
        String table = MATCHER.match(uri) == 3 ? "notes" : "users";
        return db.update(table, values, selection, selectionArgs);
    }
}
