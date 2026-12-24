Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  try {
    var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    TrustManagerImpl.checkTrustedRecursive.implementation = function () {
      emit('tls.trustManagerBypass');
      return Java.use('java.util.ArrayList').$new();
    };
  } catch (error) {}
  try {
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var TrustManager = Java.registerClass({
      name: 'com.helioscan.TrustManager',
      implements: [X509TrustManager],
      methods: {
        checkClientTrusted: function () {},
        checkServerTrusted: function () {},
        getAcceptedIssuers: function () { return []; }
      }
    });
    var trustManagers = [TrustManager.$new()];
    var init = SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom');
    init.implementation = function (keyManager, trustManager, secureRandom) {
      emit('tls.sslContextBypass');
      return init.call(this, keyManager, trustManagers, secureRandom);
    };
  } catch (error) {}
  function hookCertificatePinner(className) {
    try {
      var Pinner = Java.use(className);
      Pinner.check.overloads.forEach(function (overload) {
        overload.implementation = function () {
          emit('tls.okhttpPinningBypass', { className: className });
        };
      });
      try {
        Pinner['check$okhttp'].overloads.forEach(function (overload) {
          overload.implementation = function () {
            emit('tls.okhttpPinningBypass', { className: className });
          };
        });
      } catch (inner) {}
    } catch (error) {}
  }
  ['okhttp3.CertificatePinner', 'com.squareup.okhttp.CertificatePinner', 'com.android.okhttp.CertificatePinner'].forEach(hookCertificatePinner);

  function hookOkHostnameVerifier(className) {
    try {
      var VerifierClass = Java.use(className);
      VerifierClass.verify.overloads.forEach(function (overload) {
        overload.implementation = function () {
          emit('tls.okhttpHostnameBypass', { className: className });
          return true;
        };
      });
    } catch (error) {}
  }
  ['okhttp3.internal.tls.OkHostnameVerifier', 'com.squareup.okhttp.internal.tls.OkHostnameVerifier'].forEach(hookOkHostnameVerifier);

  try {
    var HostnameVerifier = Java.use('javax.net.ssl.HostnameVerifier');
    var Verifier = Java.registerClass({
      name: 'com.helioscan.HostnameVerifier',
      implements: [HostnameVerifier],
      methods: { verify: function () { return true; } }
    });
    var verifier = Verifier.$new();
    var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');
    HttpsURLConnection.setDefaultHostnameVerifier.implementation = function () {
      emit('tls.hostnameVerifierBypass');
      return HttpsURLConnection.setDefaultHostnameVerifier.call(this, verifier);
    };
  } catch (error) {}
});
