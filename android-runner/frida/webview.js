Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  var dangerous = /^(file|javascript|content):/i;

  try {
    var WebView = Java.use('android.webkit.WebView');
    WebView.loadUrl.overload('java.lang.String').implementation = function (url) {
      var value = String(url || '');
      emit('webview.loadUrl', { url: value.slice(0, 800), dangerousScheme: dangerous.test(value) });
      return this.loadUrl(url);
    };
    WebView.addJavascriptInterface.overload('java.lang.Object', 'java.lang.String').implementation = function (obj, name) {
      var className = '';
      try { if (obj && obj.$className) className = String(obj.$className()); } catch (error) {}
      emit('webview.addJavascriptInterface', { name: String(name), className: className });
      return this.addJavascriptInterface(obj, name);
    };
    WebView.setWebContentsDebuggingEnabled.implementation = function (enabled) {
      emit('webview.setWebContentsDebuggingEnabled', { enabled: Boolean(enabled) });
      return this.setWebContentsDebuggingEnabled(enabled);
    };
    WebView.evaluateJavascript.overload('java.lang.String', 'android.webkit.ValueCallback').implementation = function (script, callback) {
      emit('webview.evaluateJavascript', { script: String(script).slice(0, 500) });
      return this.evaluateJavascript(script, callback);
    };
  } catch (error) {}

  var hookedSettingsClasses = {};
  function hookSettings(settings) {
    try {
      if (!settings) return;
      var cls = settings.getClass();
      var name = String(cls.getName());
      if (hookedSettingsClasses[name]) return;
      hookedSettingsClasses[name] = true;
      emit('webview.settingsClass', { name: name });
      // The abstract WebSettings methods are overridden by a concrete adapter
      // (ContentSettingsAdapter on AOSP WebView, WebSettingsAdapter on older
      // builds). Hook the concrete class directly; hooks on android.webkit.
      // WebSettings are bypassed by the override.
      var settingNames = [
        'setJavaScriptEnabled',
        'setAllowFileAccess',
        'setAllowContentAccess',
        'setAllowFileAccessFromFileURLs',
        'setAllowUniversalAccessFromFileURLs',
        'setDomStorageEnabled',
        'setDatabaseEnabled',
        'setSavePassword',
        'setJavaScriptCanOpenWindowsAutomatically',
        'setSupportMultipleWindows',
        'setMixedContentMode',
        'setSafeBrowsingEnabled',
      ];
      function hookConcrete(target, label) {
        var hooked = 0;
        settingNames.forEach(function (methodName) {
          try {
            target[methodName].overloads.forEach(function (overload) {
              if (overload.argumentTypes.length !== 1) return;
              overload.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                emit('webview.setting', { setting: methodName, value: Boolean(args[0]), implementation: label });
                return overload.call(this, ...args);
              };
              hooked += 1;
            });
          } catch (error) { /* method not present on this implementation */ }
        });
        emit('webview.settingsHooked', { implementation: label, hooked: hooked });
        return hooked;
      }
      try { hookConcrete(Java.use(name), name); } catch (error) {
        emit('webview.settingsError', { implementation: name, message: String(error) });
      }
      // WebView classes live in the WebView class loader, not the app's
      // loader. Resolve the concrete adapter through the loader that owns the
      // settings instance; Java.use(name) alone throws ClassNotFound.
      try {
        var loader = settings.getClass().getClassLoader();
        var factory = Java.ClassFactory.get(loader);
        hookConcrete(factory.use(name), name + ' (loader)');
      } catch (error) {
        emit('webview.settingsError', { implementation: name + ' (loader)', message: String(error) });
      }
      try {
        var declared = cls.class.getDeclaredMethods();
        var names = {};
        for (var declaredIndex = 0; declaredIndex < declared.length; declaredIndex += 1) {
          var declaredName = String(declared[declaredIndex].getName());
          if (/^set[A-Z]/.test(declaredName)) names[declaredName] = true;
        }
        emit('webview.settingsDeclared', { count: Object.keys(names).length, names: Object.keys(names).slice(0, 30) });
        Object.keys(names).forEach(function (methodName) {
          if (settingNames.indexOf(methodName) !== -1) return;
          try {
            cls[methodName].overloads.forEach(function (overload) {
              if (overload.argumentTypes.length !== 1) return;
              overload.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                emit('webview.setting', { setting: methodName, value: Boolean(args[0]), implementation: name + ' (declared)' });
                return overload.call(this, ...args);
              };
            });
          } catch (error) { /* method not present on the wrapper */ }
        });
      } catch (error) {
        emit('webview.settingsError', { implementation: name + ' (declared)', message: String(error) });
      }
      [
        'setJavaScriptEnabled',
        'setAllowFileAccess',
        'setAllowContentAccess',
        'setAllowFileAccessFromFileURLs',
        'setAllowUniversalAccessFromFileURLs',
        'setDomStorageEnabled',
        'setDatabaseEnabled',
        'setSavePassword',
        'setJavaScriptCanOpenWindowsAutomatically',
        'setSupportMultipleWindows',
        'setMixedContentMode',
        'setSafeBrowsingEnabled',
      ].forEach(function (methodName) {
        try {
          cls[methodName].overloads.forEach(function (overload) {
            if (overload.argumentTypes.length !== 1) return;
            overload.implementation = function () {
              var args = Array.prototype.slice.call(arguments);
              emit('webview.setting', { setting: methodName, value: Boolean(args[0]), implementation: name });
              return overload.call(this, ...args);
            };
          });
        } catch (error) { /* method not present on this implementation */ }
      });
    } catch (error) { /* keep going */ }
  }
  try {
    var WebViewForSettings = Java.use('android.webkit.WebView');
    WebViewForSettings.getSettings.implementation = function () {
      var settings = this.getSettings();
      hookSettings(settings);
      return settings;
    };
  } catch (error) {}
  try {
    var Settings = Java.use('android.webkit.WebSettings');
    [
      'setJavaScriptEnabled',
      'setAllowFileAccess',
      'setAllowContentAccess',
      'setAllowFileAccessFromFileURLs',
      'setAllowUniversalAccessFromFileURLs',
      'setDomStorageEnabled',
      'setDatabaseEnabled',
      'setSavePassword',
      'setJavaScriptCanOpenWindowsAutomatically',
      'setSupportMultipleWindows',
      'setMixedContentMode',
      'setSafeBrowsingEnabled',
    ].forEach(function (name) {
      try {
        Settings[name].implementation = function (value) {
          emit('webview.setting', { setting: name, value: Boolean(value) });
          return this[name](value);
        };
      } catch (error) {}
    });
  } catch (error) {}

  try {
    var WebViewClient = Java.use('android.webkit.WebViewClient');
    WebViewClient.onReceivedSslError.implementation = function (view, handler, sslError) {
      emit('webview.onReceivedSslError', { error: String(sslError).slice(0, 300) });
      return this.onReceivedSslError(view, handler, sslError);
    };
    WebViewClient.shouldOverrideUrlLoading.overload('android.webkit.WebView', 'java.lang.String').implementation = function (view, url) {
      emit('webview.shouldOverrideUrlLoading', { url: String(url).slice(0, 800) });
      return this.shouldOverrideUrlLoading(view, url);
    };
  } catch (error) {}

  try {
    var WebChromeClient = Java.use('android.webkit.WebChromeClient');
    WebChromeClient.onJsAlert.overload('android.webkit.WebView', 'java.lang.String', 'java.lang.String', 'android.webkit.JsResult').implementation = function (view, url, message, result) {
      emit('webview.onJsAlert', { url: String(url).slice(0, 500), message: String(message).slice(0, 300) });
      return this.onJsAlert(view, url, message, result);
    };
  } catch (error) {}

  emit('webview.ready', {});
});
