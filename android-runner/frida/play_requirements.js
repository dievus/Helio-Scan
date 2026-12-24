Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }

  var PLAY_STORE = 'com.android.vending';
  var packageName = '';
  try {
    var ActivityThread = Java.use('android.app.ActivityThread');
    try { packageName = String(ActivityThread.currentProcessName() || ''); } catch (error) {}
    if (!packageName) {
      try { packageName = String(ActivityThread.currentPackageName() || ''); } catch (error) {}
    }
    if (!packageName) {
      var app = ActivityThread.currentApplication();
      if (app) packageName = String(app.getPackageName());
    }
    packageName = packageName.split(':')[0];
  } catch (error) { /* package lookup is best effort */ }

  var spoofed = null;
  var certB64 = '__HELIOSCAN_PLAY_CERT_B64__';
  if (certB64 && certB64.indexOf('__HELIOSCAN_') !== 0) {
    try {
      var Signature = Java.use('android.content.pm.Signature');
      var Base64 = Java.use('android.util.Base64');
      var der = Base64.decode(certB64, 0);
      spoofed = Java.array('android.content.pm.Signature', [Signature.$new(der)]);
      emit('play.signatureSource', { source: 'original-play-certificate' });
    } catch (error) {
      emit('play.signatureSource', { source: 'unavailable', error: String(error).slice(0, 200) });
    }
  }

  // Play-installed attribution. PairIP and some licensing SDKs check this
  // before they will run their license flow.
  try {
    var PM = Java.use('android.content.pm.PackageManager');
    PM.getInstallerPackageName.overload('java.lang.String').implementation = function (name) {
      emit('play.installer', { api: 'getInstallerPackageName', package: String(name), returned: PLAY_STORE });
      return PLAY_STORE;
    };
  } catch (error) { /* API unavailable */ }

  // API 30+ exposes the same attribution through InstallSourceInfo.
  try {
    var InstallSourceInfo = Java.use('android.content.pm.InstallSourceInfo');
    ['getInstallingPackageName', 'getInitiatingPackageName', 'getOriginatingPackageName'].forEach(function (name) {
      try {
        InstallSourceInfo[name].implementation = function () {
          emit('play.installer', { api: name, package: packageName, returned: PLAY_STORE });
          return PLAY_STORE;
        };
      } catch (error) { /* optional method */ }
    });
  } catch (error) { /* pre-API 30 */ }

  // Signature checks. When the runner knows the original Play certificate it
  // replaces the placeholder above and returns that certificate. Otherwise
  // the hooks are a no-op, which is correct for a Play-installed app.
  try {
    var PM2 = Java.use('android.content.pm.PackageManager');
    var flags = 0x00000040; // GET_SIGNATURES
    var current = null;
    try {
      var info = PM2.getPackageInfo(packageName, flags);
      current = info.signatures.value;
    } catch (error) { /* package lookup failed */ }
    var replacement = spoofed || current;
    if (replacement) {
      var getInfo = PM2.getPackageInfo.overload('java.lang.String', 'int');
      getInfo.implementation = function (name, requestedFlags) {
        var result = getInfo.call(this, name, requestedFlags);
        if (String(name) === packageName) {
          try { result.signatures.value = replacement; } catch (error) { /* field unavailable */ }
        }
        return result;
      };
      try {
        var getInfoFlags = PM2.getPackageInfo.overload('java.lang.String', 'android.content.pm.PackageManager$PackageInfoFlags');
        getInfoFlags.implementation = function (name, requestedFlags) {
          var result = getInfoFlags.call(this, name, requestedFlags);
          if (String(name) === packageName) {
            try { result.signatures.value = replacement; } catch (error) { /* field unavailable */ }
          }
          return result;
        };
      } catch (error) { /* pre-API 33 */ }
      try {
        var SigningInfo = Java.use('android.content.pm.SigningInfo');
        SigningInfo.getApkContentsSigners.implementation = function () { return replacement; };
        SigningInfo.getSigningCertificateHistory.implementation = function () { return replacement; };
        SigningInfo.hasMultipleSigners.implementation = function () { return false; };
      } catch (error) { /* no signingInfo */ }
      emit('play.signature', { package: packageName, spoofed: Boolean(spoofed), source: spoofed ? 'original-play-certificate' : 'installed-signature' });
    }
  } catch (error) {
    emit('play.signature', { package: packageName, spoofed: false, error: String(error).slice(0, 200) });
  }

  try {
    var PM3 = Java.use('android.content.pm.PackageManager');
    PM3.checkSignatures.overload('java.lang.String', 'java.lang.String').implementation = function (a, b) {
      emit('play.checkSignatures', { first: String(a), second: String(b), returned: 0 });
      return 0; // SIGNATURE_MATCH
    };
  } catch (error) { /* optional overload */ }

  // Play Integrity and licensing are reported, not faked. A fabricated
  // integrity token is rejected by Google's server and would hide whether the
  // app actually depends on it.
  try {
    var IntegrityManager = Java.use('com.google.android.play.core.integrity.IntegrityManager');
    IntegrityManager.requestIntegrityToken.implementation = function (request) {
      emit('play.integrity', { api: 'IntegrityManager.requestIntegrityToken' });
      return this.requestIntegrityToken(request);
    };
  } catch (error) { /* Play Integrity not bundled */ }
  try {
    var StandardIntegrityManager = Java.use('com.google.android.play.core.integrity.StandardIntegrityManager');
    StandardIntegrityManager.prepareIntegrityToken.implementation = function (request) {
      emit('play.integrity', { api: 'StandardIntegrityManager.prepareIntegrityToken' });
      return this.prepareIntegrityToken(request);
    };
  } catch (error) { /* optional API */ }
  try {
    var LicenseChecker = Java.use('com.google.android.vending.licensing.LicenseChecker');
    ['checkAccess', 'checkAccessAsync'].forEach(function (name) {
      try {
        LicenseChecker[name].implementation = function () {
          emit('play.licensing', { api: name });
          return this[name].apply(this, arguments);
        };
      } catch (error) { /* optional method */ }
    });
  } catch (error) { /* licensing SDK not bundled */ }

  emit('play.ready', {
    package: packageName,
    installer: PLAY_STORE,
    signature_spoofed: Boolean(spoofed),
  });
});
