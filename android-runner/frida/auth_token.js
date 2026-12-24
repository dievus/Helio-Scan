Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  var tokenKey = /token|jwt|bearer|access|refresh|session|auth|cookie|credential/i;
  // Analytics SDKs reuse token-like key names for session ids, advertising
  // ids, push registration tokens, and ad URLs. None of those authenticate a
  // user, so they must not be reported as authentication tokens.
  var junkTokenKey = /session[._-]?info|session[._-]?id|advertising[._-]?id|\bgaid\b|\bhoaid\b|applovin|compass[._-]?random|random[._-]?token|gads|doubleclick|appmetrica|push[._-]?token/i;
  var uuidValue = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  var urlValue = /^(?:https?|wss?):\/\//i;

  function capture(source, key, value) {
    var name = String(key || '');
    var secret = String(value || '');
    if (!tokenKey.test(name) && !/^eyJ[A-Za-z0-9_-]+\./.test(secret)) return;
    if (!secret || secret.length < 6 || secret.length > 4000) return;
    if (/^(null|none|true|false|-|—|<redacted>)$/i.test(secret)) return;
    var looksJwt = /^eyJ[A-Za-z0-9_-]+\./.test(secret);
    if (!looksJwt && junkTokenKey.test(name)) return;
    if (!looksJwt && urlValue.test(secret)) return;
    if (uuidValue.test(secret)) return;
    emit('auth.token', {
      source: source,
      key: name.slice(0, 120),
      value: secret.slice(0, 4000),
      sensitive: true,
      credential: true,
      looksJwt: looksJwt,
    });
  }

  try {
    var SharedPreferences = Java.use('android.app.SharedPreferencesImpl');
    SharedPreferences.getString.implementation = function (key, fallback) {
      var value = this.getString(key, fallback);
      capture('SharedPreferences.getString', key, value);
      return value;
    };
  } catch (error) {}

  try {
    var Editor = Java.use('android.app.SharedPreferencesImpl$EditorImpl');
    Editor.putString.implementation = function (key, value) {
      capture('SharedPreferences.putString', key, value);
      return this.putString(key, value);
    };
  } catch (error) {}

  try {
    var AccountManager = Java.use('android.accounts.AccountManager');
    ['getAuthToken', 'blockingGetAuthToken'].forEach(function (name) {
      try {
        AccountManager[name].overloads.forEach(function (overload) {
          overload.implementation = function () {
            var result = overload.call(this, ...arguments);
            try {
              var future = result;
              if (future && future.getResult) {
                var bundle = future.getResult();
                if (bundle) {
                  capture('AccountManager.' + name, 'authToken', String(bundle.getString('authtoken') || ''));
                }
              }
            } catch (error) {}
            return result;
          };
        });
      } catch (error) {}
    });
  } catch (error) {}

  try {
    var HttpURLConnection = Java.use('java.net.HttpURLConnection');
    HttpURLConnection.setRequestProperty.implementation = function (key, value) {
      if (/authorization|cookie|x-api-key|token/i.test(String(key || ''))) {
        capture('HttpURLConnection.setRequestProperty', key, value);
      }
      return this.setRequestProperty(key, value);
    };
  } catch (error) {}

  try {
    var RequestBuilder = Java.use('okhttp3.Request$Builder');
    ['addHeader', 'header'].forEach(function (name) {
      try {
        RequestBuilder[name].implementation = function (key, value) {
          if (/authorization|cookie|x-api-key|token/i.test(String(key || ''))) {
            capture('okhttp3.' + name, key, value);
          }
          return this[name](key, value);
        };
      } catch (error) {}
    });
  } catch (error) {}

  try {
    var CookieManager = Java.use('android.webkit.CookieManager');
    CookieManager.getCookie.implementation = function (url) {
      var value = this.getCookie(url);
      if (value) capture('CookieManager.getCookie', 'cookie', value);
      return value;
    };
  } catch (error) {}

  emit('auth.ready', {});
});
