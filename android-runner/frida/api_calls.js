Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  var idPattern = /(?:^|\/)(\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\/|$)/i;

  function redact(value) {
    var text = String(value || '');
    if (!text) return '';
    if (text.length <= 12) return '[redacted]';
    return `${text.slice(0, 4)}…${text.slice(-4)}`;
  }

  function inspectUrl(method, url, headers, rawHeaders, bodyText, contentType) {
    var text = String(url || '');
    if (!text) return;
    var idor = text.match(idPattern);
    emit('api.request', {
      method: String(method || '').slice(0, 20),
      url: text.slice(0, 1200),
      scheme: text.split(':')[0],
      headers: headers || {},
      body_bytes: bodyText ? String(bodyText).length : 0,
      content_type: contentType || null,
      idorCandidate: Boolean(idor),
      idorSegment: idor ? idor[1] : null,
    });
    if (idor) {
      var segment = idor[1];
      var replacement = /^\d+$/.test(segment)
        ? String(Math.max(0, Number(segment) + 1))
        : '00000000-0000-4000-8000-000000000000';
      emit('api.idor_candidate', {
        method: String(method || '').slice(0, 20),
        url: text.slice(0, 1200),
        segment: segment,
        suggested: replacement,
      });
      // Full headers are kept only for the active replay step. The API removes
      // this observation before findings and logs are written.
      emit('api.replay_candidate', {
        method: String(method || '').slice(0, 20),
        url: text.slice(0, 1200),
        segment: segment,
        suggested: replacement,
        headers: rawHeaders || {},
        body: bodyText || null,
        content_type: contentType || null,
      });
    }
  }

  try {
    var RequestBuilder = Java.use('okhttp3.Request$Builder');
    var build = RequestBuilder.build;
    RequestBuilder.build.implementation = function () {
      var request = build.call(this);
      try {
        var headers = {};
        var rawHeaders = {};
        var names = request.headers().names().toArray();
        for (var index = 0; index < names.length; index += 1) {
          var name = String(names[index]);
          var value = String(request.header(name) || '');
          rawHeaders[name] = value;
          headers[name] = /authorization|cookie|token|api-key/i.test(name) ? redact(value) : value.slice(0, 300);
        }
        var bodyText = null;
        var contentType = null;
        try {
          var requestBody = request.body();
          if (requestBody) {
            contentType = String(requestBody.contentType() || '');
            var OkioBuffer = Java.use('okio.Buffer');
            var buffer = OkioBuffer.$new();
            requestBody.writeTo(buffer);
            bodyText = String(buffer.readUtf8());
          }
        } catch (bodyError) {}
        inspectUrl(request.method(), request.url().toString(), headers, rawHeaders, bodyText, contentType);
      } catch (error) {}
      return request;
    };
  } catch (error) {}

  // java.net.HttpURLConnection is an abstract class; the JVM dispatches to a
  // concrete implementation (com.android.okhttp.internal.huc.* or
  // sun.net.www.protocol.*). Hooking the abstract class never observes the
  // app's calls, so wrap each connection returned by URL.openConnection and
  // hook the concrete class instead.
  var connectionClasses = {};
  var connectionState = {};
  function stateFor(connection) {
    var key = 'default';
    try { key = String(connection.hashCode()); } catch (error) {}
    if (!connectionState[key]) connectionState[key] = { method: '', headers: {}, rawHeaders: {} };
    return connectionState[key];
  }
  var inspectedConnections = {};
  function hookTarget(target, label) {
    if (!target) return;
    try {
      target.setRequestMethod.overload('java.lang.String').implementation = function (method) {
        stateFor(this).method = String(method || '');
        return this.setRequestMethod(method);
      };
    } catch (error) {}
    try {
      target.setRequestProperty.overload('java.lang.String', 'java.lang.String').implementation = function (key, value) {
        var state = stateFor(this);
        var headerName = String(key || '');
        var headerValue = String(value || '');
        state.rawHeaders[headerName] = headerValue;
        state.headers[headerName] = /authorization|cookie|token|api-key/i.test(headerName) ? redact(headerValue) : headerValue.slice(0, 300);
        return this.setRequestProperty(key, value);
      };
    } catch (error) {}
    function inspectOnce(self, fallbackMethod) {
      try {
        var state = stateFor(self);
        var url = String(self.getURL().toString());
        var key = `${state.method || fallbackMethod} ${url}`;
        if (inspectedConnections[key]) return;
        inspectedConnections[key] = true;
        inspectUrl(state.method || fallbackMethod, url, state.headers, state.rawHeaders);
      } catch (error) {}
    }
    try {
      target.getInputStream.overload().implementation = function () {
        inspectOnce(this, 'GET');
        return this.getInputStream();
      };
    } catch (error) {}
    try {
      target.getOutputStream.overload().implementation = function () {
        inspectOnce(this, 'POST');
        return this.getOutputStream();
      };
    } catch (error) {}
    try {
      // A connection that only asks for the response code never calls
      // getInputStream directly in the wrapper, so inspect here too.
      target.getResponseCode.overload().implementation = function () {
        inspectOnce(this, 'GET');
        return this.getResponseCode();
      };
    } catch (error) {}
  }
  function hookConnection(connection) {
    try {
      if (!connection) return;
      var className = String(connection.getClass().getName());
      if (connectionClasses[className]) return;
      connectionClasses[className] = true;
      emit('api.connectionClass', { name: className });
      var target = null;
      try { target = Java.use(className); } catch (error) {
        try {
          var loader = connection.getClass().getClassLoader();
          target = Java.ClassFactory.get(loader).use(className);
        } catch (loaderError) {
          emit('api.connectionError', { name: className, message: String(loaderError) });
          return;
        }
      }
      hookTarget(target, className);
    } catch (error) {
      emit('api.connectionError', { message: String(error) });
    }
  }
  // Hook the concrete platform implementations up front as well. A GET may
  // resolve to an inherited getInputStream on the parent implementation, and
  // only the first connection's runtime class was wrapped in the old code.
  [
    'com.android.okhttp.internal.huc.HttpURLConnectionImpl',
    'com.android.okhttp.internal.huc.HttpsURLConnectionImpl',
    'sun.net.www.protocol.http.HttpURLConnection',
    'sun.net.www.protocol.https.HttpsURLConnectionImpl',
  ].forEach(function (name) {
    try {
      connectionClasses[name] = true;
      hookTarget(Java.use(name), name);
      emit('api.connectionClass', { name: name, source: 'preload' });
    } catch (error) { /* class not present on this runtime */ }
  });
  try {
    var URLClass = Java.use('java.net.URL');
    URLClass.openConnection.overloads.forEach(function (overload) {
      overload.implementation = function () {
        var connection = overload.call(this, ...arguments);
        hookConnection(connection);
        return connection;
      };
    });
  } catch (error) {}

  try {
    var OkHttpClient = Java.use('okhttp3.OkHttpClient');
    var newWebSocket = OkHttpClient.newWebSocket;
    newWebSocket.implementation = function (request, listener) {
      try {
        var url = String(request.url().toString());
        emit('api.websocket', { url: url.slice(0, 1200), scheme: url.split(':')[0] });
      } catch (error) {}
      return newWebSocket.call(this, request, listener);
    };
  } catch (error) {}

  try {
    var WebView = Java.use('android.webkit.WebView');
    WebView.loadUrl.overload('java.lang.String').implementation = function (url) {
      var text = String(url || '');
      if (/^https?:/i.test(text)) inspectUrl('WEBVIEW', text, {});
      return this.loadUrl(url);
    };
  } catch (error) {}

  emit('api.ready', {});
});
