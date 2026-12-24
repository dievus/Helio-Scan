Java.perform(function () {
  // The runner replaces this marker with a 15-digit value for synthetic mode.
  var SYNTHETIC_IMEI = "__HELIOSCAN_SYNTHETIC_IMEI__";
  var synthetic = /^\d{15}$/.test(SYNTHETIC_IMEI) ? SYNTHETIC_IMEI : null;

  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  function stack() {
    try {
      return Java.use('android.util.Log').getStackTraceString(Java.use('java.lang.Throwable').$new()).split('\n').slice(0, 7).join('\n');
    } catch (error) {
      return null;
    }
  }

  function hookTelephony(name) {
    try {
      var TelephonyManager = Java.use('android.telephony.TelephonyManager');
      if (!TelephonyManager[name]) return;
      TelephonyManager[name].overloads.forEach(function (overload) {
        overload.implementation = function () {
          if (synthetic) {
            emit('telephony.' + name, {
              value: synthetic,
              original: null,
              synthetic: true,
              stack: stack(),
            });
            return synthetic;
          }
          try {
            var value = overload.call(this, ...arguments);
            emit('telephony.' + name, {
              value: value,
              original: value,
              synthetic: false,
              stack: stack(),
            });
            return value;
          } catch (error) {
            emit('telephony.' + name, {
              error: String(error),
              synthetic: false,
              stack: stack(),
            });
            throw error;
          }
        };
      });
    } catch (error) {
      emit('telephony.error', { method: name, error: String(error) });
    }
  }

  ['getImei', 'getMeid', 'getDeviceId', 'getSubscriberId', 'getSimSerialNumber', 'getLine1Number'].forEach(hookTelephony);

  try {
    var Secure = Java.use('android.provider.Settings$Secure');
    var originalGetString = Secure.getString.overload('android.content.ContentResolver', 'java.lang.String');
    originalGetString.implementation = function (resolver, name) {
      var value = originalGetString.call(Secure, resolver, name);
      if (String(name) === 'android_id') {
        emit('telephony.androidId', { value: value, stack: stack() });
      }
      return value;
    };
  } catch (error) {}

  emit('telephony.ready', { synthetic: Boolean(synthetic) });
});
