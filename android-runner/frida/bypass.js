Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type, bypassed: true }, data || {}));
  }

  // Defeat common emulator indicators.
  try {
    var Build = Java.use('android.os.Build');
    var replacements = {
      FINGERPRINT: 'google/panther/panther:14/UQ1A.240205.004/11269751:user/release-keys',
      MODEL: 'Pixel 7',
      MANUFACTURER: 'Google',
      BRAND: 'google',
      DEVICE: 'panther',
      PRODUCT: 'panther',
      HARDWARE: 'panther',
      BOARD: 'panther',
      BOOTLOADER: 'unknown',
      TYPE: 'user',
      TAGS: 'release-keys',
      HOST: 'abfarm',
      USER: 'android-build',
      DISPLAY: 'UQ1A.240205.004',
    };
    Object.keys(replacements).forEach(function (field) {
      try {
        Build[field].value = replacements[field];
        emit('bypass.emulatorCheck', { field: field });
      } catch (error) { /* field is not writable on this platform */ }
    });
  } catch (error) { /* Build unavailable */ }

  // Hide root-related files from common root checks.
  try {
    var File = Java.use('java.io.File');
    File.exists.implementation = function () {
      var path = String(this.getAbsolutePath());
      if (/su|superuser|magisk|busybox|xbin|sbin|frida|rootbeer|daemonsu|supersu/i.test(path)) {
        emit('bypass.rootCheck', { path: path });
        return false;
      }
      return this.exists();
    };
  } catch (error) { /* File hook unavailable */ }

  // RootBeer and similar libraries.
  try {
    var RootBeer = Java.use('com.scottyab.rootbeer.RootBeer');
    [
      'isRooted',
      'isRootedWithoutBusyBoxCheck',
      'isRootedWithBusyBoxCheck',
      'detectRootManagementApps',
      'detectPotentiallyDangerousApps',
      'detectRootCloakingApps',
      'checkForBinary',
      'checkForDangerousProps',
      'checkForMagiskBinary',
      'checkForRWPaths',
      'checkSuExists',
    ].forEach(function (method) {
      try {
        RootBeer[method].implementation = function () {
          emit('bypass.rootCheck', { api: 'RootBeer.' + method });
          return false;
        };
      } catch (error) { /* method not present */ }
    });
  } catch (error) { /* RootBeer not bundled */ }

  // Debugger detection.
  try {
    var Debug = Java.use('android.os.Debug');
    Debug.isDebuggerConnected.implementation = function () {
      emit('bypass.debuggerCheck', { api: 'Debug.isDebuggerConnected' });
      return false;
    };
    try {
      Debug.waitingForDebugger.implementation = function () {
        emit('bypass.debuggerCheck', { api: 'Debug.waitingForDebugger' });
        return false;
      };
    } catch (error) { /* waitingForDebugger unavailable */ }
  } catch (error) { /* Debug hook unavailable */ }

  // Block shell-based root probes.
  try {
    var Runtime = Java.use('java.lang.Runtime');
    Runtime.exec.overloads.forEach(function (overload) {
      overload.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        var command = args.map(function (value) {
          if (value === null || value === undefined) return '';
          try { return String(value); } catch (error) { return ''; }
        }).join(' ');
        if (/su\b|magisk|busybox|superuser|daemonsu/i.test(command)) {
          emit('bypass.rootCheck', { command: command.slice(0, 200) });
          throw Java.use('java.io.IOException').$new('not found');
        }
        return overload.call(this, ...args);
      };
    });
  } catch (error) { /* Runtime hook unavailable */ }

  try {
    var ProcessBuilder = Java.use('java.lang.ProcessBuilder');
    var originalStart = ProcessBuilder.start;
    ProcessBuilder.start.implementation = function () {
      var command = '';
      try { command = this.command().join(' '); } catch (error) { command = ''; }
      if (/su\b|magisk|busybox|superuser|daemonsu/i.test(command)) {
        emit('bypass.rootCheck', { command: command.slice(0, 200) });
        throw Java.use('java.io.IOException').$new('not found');
      }
      return originalStart.call(this);
    };
  } catch (error) { /* ProcessBuilder hook unavailable */ }

  // Hide developer/ADB settings that are commonly treated as root signals.
  try {
    var SettingsGlobal = Java.use('android.provider.Settings$Global');
    SettingsGlobal.getInt.overloads.forEach(function (overload) {
      overload.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        var name = String(args[1] || '');
        if (/adb_enabled|development_settings_enabled/i.test(name)) {
          emit('bypass.rootCheck', { setting: name });
          return 0;
        }
        return overload.call(this, ...args);
      };
    });
  } catch (error) { /* Global settings hook unavailable */ }

  try {
    var SettingsSecure = Java.use('android.provider.Settings$Secure');
    SettingsSecure.getInt.overloads.forEach(function (overload) {
      overload.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        var name = String(args[1] || '');
        if (/adb_enabled/i.test(name)) {
          emit('bypass.rootCheck', { setting: name });
          return 0;
        }
        return overload.call(this, ...args);
      };
    });
  } catch (error) { /* Secure settings hook unavailable */ }

  try {
    var ActivityManager = Java.use('android.app.ActivityManager');
    ActivityManager.isRunningInTestHarness.implementation = function () {
      emit('bypass.emulatorCheck', { api: 'ActivityManager.isRunningInTestHarness' });
      return false;
    };
  } catch (error) { /* ActivityManager hook unavailable */ }

  // Common system property checks.
  try {
    var System = Java.use('java.lang.System');
    System.getProperty.overload('java.lang.String').implementation = function (key) {
      var name = String(key || '');
      if (/ro\.debuggable/i.test(name)) {
        emit('bypass.rootCheck', { property: name });
        return '0';
      }
      if (/ro\.secure|ro\.build\.selinux/i.test(name)) {
        emit('bypass.rootCheck', { property: name });
        return '1';
      }
      if (/service\.adb\.root/i.test(name)) {
        emit('bypass.rootCheck', { property: name });
        return '0';
      }
      return this.getProperty(key);
    };
  } catch (error) { /* System property hook unavailable */ }

  // Common root-management packages.
  try {
    var rootPackages = /com\.topjohnwu\.magisk|com\.koushikdutta\.superuser|com\.noshufou\.android\.su|eu\.chainfire\.supersu|com\.thirdparty\.superuser|me\.phh\.superuser|com\.kingroot|com\.joeykrim\.rootcheck/i;
    var PackageManager = Java.use('android.content.pm.PackageManager');
    PackageManager.getPackageInfo.overload('java.lang.String', 'int').implementation = function (name, flags) {
      if (rootPackages.test(String(name || ''))) {
        emit('bypass.rootCheck', { package: String(name) });
        throw Java.use('android.content.pm.PackageManager$NameNotFoundException').$new(String(name));
      }
      return this.getPackageInfo(name, flags);
    };
  } catch (error) { /* PackageManager hook unavailable */ }

  // Play Integrity and SafetyNet attestation hooks.
  try {
    var IntegrityManager = Java.use('com.google.android.play.core.integrity.IntegrityManager');
    IntegrityManager.requestIntegrityToken.implementation = function (request) {
      emit('bypass.integrity', { api: 'IntegrityManager.requestIntegrityToken' });
      return this.requestIntegrityToken(request);
    };
  } catch (error) { /* Play Integrity not bundled */ }
  // Do not fabricate an integrity token. The Play Integrity verdict is verified
  // by the app's server; a fake token is rejected and hides the real gate.
  try {
    var SafetyNet = Java.use('com.google.android.gms.safetynet.SafetyNet');
    SafetyNet.getClient.implementation = function (context) {
      emit('bypass.integrity', { api: 'SafetyNet.getClient' });
      return this.getClient(context);
    };
  } catch (error) { /* SafetyNet not bundled */ }

  // Frida detection surfaces.
  try {
    var File = Java.use('java.io.File');
    var originalExists = File.exists;
    File.exists.implementation = function () {
      var path = String(this.getAbsolutePath());
      if (/frida|gum-js-loop|gmain|linjector|re\.frida\.server|frida-server/i.test(path)) {
        emit('bypass.fridaCheck', { path: path });
        return false;
      }
      return originalExists.call(this);
    };
  } catch (error) { /* File hook unavailable */ }
  try {
    var PackageManager = Java.use('android.content.pm.PackageManager');
    PackageManager.getPackageInfo.overload('java.lang.String', 'int').implementation = function (name, flags) {
      if (/re\.frida\.server|frida/i.test(String(name || ''))) {
        emit('bypass.fridaCheck', { package: String(name) });
        throw Java.use('android.content.pm.PackageManager$NameNotFoundException').$new(String(name));
      }
      return this.getPackageInfo(name, flags);
    };
  } catch (error) { /* PackageManager hook unavailable */ }

  // /proc/self/maps scanners used by app-specific Frida detection
  // read the process map and look for frida/gum/gmain markers. Filter those
  // lines at the reader so app-specific detection code sees a clean map.
  try {
    var BufferedReader = Java.use('java.io.BufferedReader');
    BufferedReader.readLine.implementation = function () {
      var line = this.readLine();
      if (line && /frida|gum-js-loop|gmain|linjector/i.test(String(line).toLowerCase())) {
        emit('bypass.fridaCheck', { source: 'BufferedReader.readLine' });
        return '';
      }
      return line;
    };
  } catch (error) { /* BufferedReader hook unavailable */ }
});
