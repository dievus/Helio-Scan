Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  var interesting = /isLoggedIn|isAuthenticated|isUnlocked|isDeviceSecure|isKeyguardSecure|checkPin|verifyPin|checkPassword|verifyPassword|validateToken|authenticate|getToken|getAccessToken|getRefreshToken|getAuthToken/i;
  var hooked = 0;

  try {
    var Activity = Java.use('android.app.Activity');
    ['onCreate', 'onResume', 'onNewIntent'].forEach(function (name) {
      try {
        Activity[name].overloads.forEach(function (overload) {
          overload.implementation = function () {
            emit('java.lifecycle', { method: name, className: 'android.app.Activity' });
            return overload.call(this, ...arguments);
          };
          hooked += 1;
        });
      } catch (error) {}
    });
  } catch (error) {}

  try {
    var SharedPreferences = Java.use('android.app.SharedPreferencesImpl');
    ['getBoolean', 'getString', 'getInt', 'getLong'].forEach(function (name) {
      try {
        SharedPreferences[name].overloads.forEach(function (overload) {
          overload.implementation = function () {
            var result = overload.call(this, ...arguments);
            var key = String(arguments[0] || '');
            if (/auth|login|session|token|pin|password|user|license/i.test(key)) {
              emit('java.sharedPreferences', { method: name, key: key.slice(0, 160), value: String(result).slice(0, 300) });
            }
            return result;
          };
          hooked += 1;
        });
      } catch (error) {}
    });
  } catch (error) {}

  // Do not hook java.lang.String.equals globally. It is the hottest method in
  // the runtime; instrumenting every comparison froze UI-heavy apps and made a
  // module look like a hung scan. Hook only app classes that look auth-related.
  try {
    var classes = Java.enumerateLoadedClassesSync()
      .filter((className) => !/^(?:java|javax|android|androidx|kotlin|kotlinx|com\.android|com\.google|okhttp3|retrofit2|org\.apache|com\.facebook|sun|dalvik)\./i.test(className))
      .slice(0, 2000);
    emit('java.classScan', { count: classes.length });
    classes.forEach(function (className) {
      if (!/auth|login|session|user|security|pin|password|token|lock/i.test(className)) return;
      try {
        var Cls = Java.use(className);
        var methods = Cls.class.getDeclaredMethods();
        for (var index = 0; index < methods.length; index += 1) {
          var methodName = String(methods[index].getName());
          if (!interesting.test(methodName)) continue;
          try {
            Cls[methodName].overloads.forEach(function (overload) {
              overload.implementation = function () {
                var result = overload.call(this, ...arguments);
                emit('java.method', {
                  className: className,
                  method: methodName,
                  args: Array.prototype.slice.call(arguments).map(function (value) { return String(value).slice(0, 200); }),
                  result: String(result).slice(0, 300),
                });
                return result;
              };
              hooked += 1;
            });
          } catch (error) {}
        }
      } catch (error) {}
    });
  } catch (error) {}

  emit('java.ready', { hooked: hooked });
});
