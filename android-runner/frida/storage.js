Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  // Credential keys only. Bare "key", "session", and "auth" match framework
  // and SDK status lines (FirebaseSessions, clientMethodKey, ...).
  var sensitiveKey = /^(password|passwd|pwd|pin|token|session[_-]?token|secret|api[_-]?key|apikey|credential|cookie|authorization)$/i;
  var noiseMessage = /has not backgrounded yet|Initializing Firebase|Notified CRASHLYTICS|SERVICE_VERSION_UPDATE_REQUIRED|clientMethodKey|FirebaseApp initialization|Dependency to CRASHLYTICS|device unlocked: initializing|Subscriber CRASHLYTICS|Considering local module|Selected local version|received application context|Firebase Sessions/i;

  function strictSecret(text) {
    var value = String(text || "");
    if (noiseMessage.test(value)) return null;
    var match = value.match(/\b([A-Za-z_][A-Za-z0-9_-]*)\s*[:=]\s*([^\s,;]{6,})/);
    if (!match || !sensitiveKey.test(match[1])) return null;
    var secret = match[2];
    if (/^(null|none|true|false|-|—|<redacted>)$/i.test(secret)) return null;
    if (secret.length > 200) return null;
    return { key: match[1], value: secret };
  }

  try {
    var Editor = Java.use('android.app.SharedPreferencesImpl$EditorImpl');
    Editor.putString.implementation = function (key, value) {
      var k = String(key);
      var v = String(value || '');
      emit('storage.sharedPreferences.putString', {
        key: k,
        value: v.slice(0, 200),
        sensitive: sensitiveKey.test(k) && v.length >= 6,
      });
      return this.putString(key, value);
    };
  } catch (error) {}
  try {
    var FileOutputStream = Java.use('java.io.FileOutputStream');
    FileOutputStream.$init.overload('java.lang.String').implementation = function (file) {
      emit('storage.fileOutputStream', { path: String(file).slice(0, 300), sensitive: false });
      return this.$init(file);
    };
  } catch (error) {}
  try {
    var SQLiteDatabase = Java.use('android.database.sqlite.SQLiteDatabase');
    SQLiteDatabase.rawQuery.overload('java.lang.String', '[Ljava.lang.String;').implementation = function (sql, args) {
      emit('storage.sqlite.rawQuery', { sql: String(sql).slice(0, 300), sensitive: false });
      return this.rawQuery(sql, args);
    };
  } catch (error) {}
  try {
    var Log = Java.use('android.util.Log');
    ['d', 'e', 'i', 'w', 'v'].forEach(function (level) {
      try {
        var method = Log[level].overload('java.lang.String', 'java.lang.String');
        method.implementation = function (tag, message) {
          var secret = strictSecret(message);
          emit('storage.log', {
            level: level,
            tag: String(tag),
            message: String(message).slice(0, 300),
            sensitive: Boolean(secret),
            key: secret ? secret.key : null,
            value: secret ? secret.value : null,
          });
          return method.call(this, tag, message);
        };
      } catch (error) {}
    });
  } catch (error) {}
  try {
    var ClipboardManager = Java.use('android.content.ClipboardManager');
    ClipboardManager.setPrimaryClip.implementation = function (clip) {
      var text = '';
      try {
        text = String(clip.getItemAt(0).getText() || '');
      } catch (error) {}
      var secret = strictSecret(text);
      var highEntropy = text.length >= 12 && !/^[0-9a-f-]{12,}$/i.test(text);
      emit('storage.clipboard', {
        value: text.slice(0, 200),
        sensitive: Boolean(secret) || highEntropy,
      });
      return this.setPrimaryClip(clip);
    };
  } catch (error) {}
});
