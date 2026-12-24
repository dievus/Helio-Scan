Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  var sensitiveKey = /password|passwd|pwd|pin|token|secret|api[_-]?key|apikey|credential|cookie|authorization|session/i;
  var noise = /has not backgrounded yet|Initializing Firebase|CRASHLYTICS|clientMethodKey|FirebaseApp initialization|Considering local module|Selected local version/i;

  function inspect(text) {
    var value = String(text || "");
    if (noise.test(value)) return null;
    var match = value.match(/\b([A-Za-z_][A-Za-z0-9_-]*)\s*[:=]\s*([^\s,;]{6,})/);
    if (!match || !sensitiveKey.test(match[1])) return null;
    var secret = match[2];
    if (/^(null|none|true|false|-|—|<redacted>)$/i.test(secret) || secret.length > 200) return null;
    return { key: match[1], value: secret };
  }

  try {
    var Log = Java.use('android.util.Log');
    ['v', 'd', 'i', 'w', 'e', 'wtf'].forEach(function (level) {
      try {
        var method = Log[level].overload('java.lang.String', 'java.lang.String');
        method.implementation = function (tag, message) {
          var secret = inspect(message);
          emit('logging.log', {
            level: level,
            tag: String(tag || '').slice(0, 120),
            message: String(message || '').slice(0, 400),
            sensitive: Boolean(secret),
            key: secret ? secret.key : null,
            value: secret ? secret.value : null,
          });
          return method.call(this, tag, message);
        };
      } catch (error) {}
    });
    try {
      Log.println.implementation = function (priority, tag, message) {
        var secret = inspect(message);
        emit('logging.log', {
          level: 'println',
          tag: String(tag || '').slice(0, 120),
          message: String(message || '').slice(0, 400),
          sensitive: Boolean(secret),
          key: secret ? secret.key : null,
          value: secret ? secret.value : null,
        });
        return this.println(priority, tag, message);
      };
    } catch (error) {}
  } catch (error) {}

  try {
    var PrintStream = Java.use('java.io.PrintStream');
    ['println', 'print'].forEach(function (name) {
      try {
        PrintStream[name].overload('java.lang.String').implementation = function (message) {
          var secret = inspect(message);
          if (secret) {
            emit('logging.stream', {
              stream: name,
              message: String(message || '').slice(0, 400),
              sensitive: true,
              key: secret.key,
              value: secret.value,
            });
          }
          return this[name](message);
        };
      } catch (error) {}
    });
  } catch (error) {}

  try {
    var Timber = Java.use('timber.log.Timber');
    ['d', 'i', 'w', 'e', 'v'].forEach(function (level) {
      try {
        Timber[level].overload('java.lang.String').implementation = function (message) {
          var secret = inspect(message);
          if (secret) {
            emit('logging.timber', {
              level: level,
              message: String(message || '').slice(0, 400),
              sensitive: true,
              key: secret.key,
              value: secret.value,
            });
          }
          return this[level](message);
        };
      } catch (error) {}
    });
  } catch (error) {}

  emit('logging.ready', {});
});
