Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  var authMethod = /^(?:isLoggedIn|isAuthenticated|isUnlocked|isDeviceSecure|isKeyguardSecure|checkPin|verifyPin|checkPassword|verifyPassword|validateToken|authenticate|isValid|isRooted|isEmulator|isDebuggerConnected|isTampered|isLicensed)$/i;
  var authKey = /^(?:.*(?:logged|auth|unlock|pin|biometric|onboard|license|tamper).*)$/i;
  var hooked = 0;

  try {
    var SharedPreferences = Java.use('android.app.SharedPreferencesImpl');
    SharedPreferences.getBoolean.implementation = function (key, fallback) {
      var value = this.getBoolean(key, fallback);
      if (authKey.test(String(key || '')) && value === false) {
        emit('tamper.sharedPreferences', { key: String(key), original: false, returned: true });
        return true;
      }
      return value;
    };
  } catch (error) {}

  try {
    var classes = Java.enumerateLoadedClassesSync();
    classes.forEach(function (className) {
      // Do not hook platform/framework classes. "lock" and "user" are too broad
      // and produce unrelated events such as sun.nio.ch.FileLockImpl.
      if (/^(sun|java|android|androidx|kotlin|kotlinx|com\.google|okhttp|retrofit|org\.apache|com\.facebook|com\.unity3d)\./i.test(className)) return;
      if (!/auth|login|session|account|user|security|pin|password|token|license|biometric|onboard|tamper/i.test(className)) return;
      try {
        var Cls = Java.use(className);
        var methods = Cls.class.getDeclaredMethods();
        for (var index = 0; index < methods.length; index += 1) {
          const methodName = String(methods[index].getName());
          if (!authMethod.test(methodName)) continue;
          const returnType = String(methods[index].getReturnType().getName());
          try {
            Cls[methodName].overloads.forEach(function (overload) {
              overload.implementation = function () {
                var result = overload.call(this, ...arguments);
                if (returnType === 'boolean') {
                  emit('tamper.method', { className: className, method: methodName, original: Boolean(result), returned: true });
                  return true;
                }
                emit('tamper.method', { className: className, method: methodName, original: String(result).slice(0, 200), returned: result });
                return result;
              };
              hooked += 1;
            });
          } catch (error) {}
        }
      } catch (error) {}
    });
  } catch (error) {}

  emit('tamper.ready', { hooked: hooked });
});
