Java.perform(function () {
  var callbacks = [];
  var inspected = {};
  var attempts = 0;

  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }

  function collectDomCatalog() {
    function clean(value, max) {
      return String(value == null ? "" : value).replace(/\s+/g, " ").trim().slice(0, max || 120);
    }
    function appBase() {
      return /^https?:$/i.test(location.protocol) ? location.href : "https://app.local/";
    }
    function appOrigin() {
      return /^https?:$/i.test(location.protocol) ? location.origin : "https://app.local";
    }
    function currentRoute() {
      var path = /^https?:$/i.test(location.protocol) ? location.pathname : (location.pathname && location.pathname !== "blank" ? location.pathname : "/");
      var hash = location.hash && /^#\//.test(location.hash) ? location.hash.split("?")[0].slice(0, 120) : "";
      return (path || "/") + hash;
    }
    function currentUrl() {
      return /^https?:$/i.test(location.protocol) ? location.origin + location.pathname : "https://app.local" + currentRoute();
    }
    function safeUrl(raw) {
      try {
        var url = new URL(String(raw || ""), appBase());
        if (!/^https?:$/i.test(url.protocol)) return null;
        var hashPath = "";
        if (url.hash && /^#\//.test(url.hash)) {
          var hash = url.hash.split("?")[0];
          hashPath = hash.slice(0, 120);
        }
        return {
          url: url.origin + url.pathname + hashPath,
          origin: url.origin,
          path: url.pathname + hashPath,
          external: url.origin !== appOrigin(),
          params: Array.from(new Set(Array.from(url.searchParams.keys()))).slice(0, 12),
        };
      } catch (error) {
        return null;
      }
    }
    function visible(el) {
      try {
        var style = getComputedStyle(el);
        if (!style || style.display === "none" || style.visibility === "hidden") return false;
        var rect = el.getBoundingClientRect();
        return rect.width > 1 && rect.height > 1;
      } catch (error) {
        return false;
      }
    }
    function rectOf(el) {
      try {
        var rect = el.getBoundingClientRect();
        var scale = Number(window.devicePixelRatio) || 1;
        return {
          x: Math.round(rect.left),
          y: Math.round(rect.top),
          width: Math.round(rect.width),
          height: Math.round(rect.height),
          device_x: Math.round((rect.left + rect.width / 2) * scale),
          device_y: Math.round((rect.top + rect.height / 2) * scale),
          in_viewport: rect.bottom > 0 && rect.right > 0 && rect.top < window.innerHeight && rect.left < window.innerWidth,
        };
      } catch (error) {
        return null;
      }
    }
    function hostOf(el) {
      try {
        var root = el.getRootNode && el.getRootNode();
        return root && root.host ? root.host : null;
      } catch (error) {
        return null;
      }
    }
    function scopeOf(el) {
      var host = hostOf(el);
      return host || el;
    }
    function labelText(el) {
      var direct = el.getAttribute && (el.getAttribute("aria-label") || el.getAttribute("title"));
      if (direct) return clean(direct, 100);
      var labelledBy = el.getAttribute && el.getAttribute("aria-labelledby");
      if (labelledBy) {
        var texts = String(labelledBy).split(/\s+/).map(function (id) {
          var node = document.getElementById(id);
          return node ? clean(node.innerText || node.textContent, 100) : "";
        }).filter(Boolean);
        if (texts.length) return clean(texts.join(" "), 100);
      }
      try {
        if (el.labels && el.labels.length) {
          var label = el.labels[0];
          var text = clean(label.innerText || label.textContent, 100);
          if (text) return text;
        }
      } catch (error) {}
      var scope = scopeOf(el);
      try {
        var wrap = scope.closest ? scope.closest("label, ion-item, ion-input, ion-textarea, ion-searchbar, .form-group, .field, .input-wrapper, .item, .form-field") : null;
        if (wrap && wrap !== el) {
          var inner = wrap.querySelector ? wrap.querySelector("ion-label, label, .label-text, .label, legend") : null;
          if (inner) {
            var innerText = clean(inner.innerText || inner.textContent, 100);
            if (innerText && innerText.length <= 80 && innerText !== clean(el.value || "", 100)) return innerText;
          }
          if (wrap.tagName && /^(?:ION-INPUT|ION-TEXTAREA|ION-SEARCHBAR)$/i.test(wrap.tagName)) {
            var wrapLabel = clean(wrap.getAttribute("label") || wrap.getAttribute("aria-label") || wrap.getAttribute("placeholder"), 100);
            if (wrapLabel) return wrapLabel;
          }
        }
        var sibling = scope.previousElementSibling || el.previousElementSibling;
        if (sibling && /^(?:LABEL|ION-LABEL)$/i.test(sibling.tagName || "")) {
          var siblingText = clean(sibling.innerText || sibling.textContent, 100);
          if (siblingText && siblingText.length <= 80) return siblingText;
        }
      } catch (error) {}
      return "";
    }
    function fieldType(el) {
      var tag = (el.tagName || "").toLowerCase();
      if (tag === "textarea") return "textarea";
      if (tag === "select") return "select";
      if (tag === "input") return String(el.getAttribute("type") || "text").toLowerCase();
      if (el.isContentEditable) return "contenteditable";
      return "text";
    }
    function collectFrame(root, out, frameUrl, depth) {
      if (!root || depth > 2) return;
      var walker = document.createTreeWalker ? document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT) : null;
      var seen = [];
      if (root.querySelectorAll) {
        var list = root.querySelectorAll("*");
        for (var i = 0; i < list.length; i += 1) seen.push(list[i]);
      }
      for (var index = 0; index < seen.length && index < 12000; index += 1) {
        var el = seen[index];
        try {
          if (el.shadowRoot && el.shadowRoot !== root) collectFrame(el.shadowRoot, out, frameUrl, depth + 1);
        } catch (error) {}
        var tag = (el.tagName || "").toLowerCase();
        if (!tag) continue;
        if (!visible(el)) continue;
        var isContentEditable = false;
        try { isContentEditable = Boolean(el.isContentEditable); } catch (error) {}
        var inputLike = tag === "input" || tag === "textarea" || tag === "select" || isContentEditable;
        if (inputLike) {
          var type = fieldType(el);
          if (tag === "input" && /^(?:hidden|submit|button|reset|image|checkbox|radio|file)$/i.test(type)) continue;
          var scope = scopeOf(el);
          var placeholder = clean(el.getAttribute("placeholder") || (scope.getAttribute && (scope.getAttribute("placeholder") || scope.getAttribute("label"))) || "", 80);
          var name = clean(el.getAttribute("name") || el.getAttribute("formcontrolname") || el.getAttribute("ng-reflect-name") || "", 80);
          var id = clean(el.id || (scope.id ? scope.id : ""), 80);
          var label = labelText(el);
          if (!label && placeholder) label = placeholder;
          if (!label && name) label = name;
          if (!label && id) label = id;
          out.fields.push({
            kind: type === "select" ? "select" : (type === "password" ? "password" : "text"),
            tag: tag,
            type: type,
            name: name || null,
            id: id || null,
            dom_index: out.fields.length,
            placeholder: placeholder || null,
            label: label || null,
            aria_label: clean(el.getAttribute("aria-label") || "", 100) || null,
            autocomplete: clean(el.getAttribute("autocomplete") || "", 60) || null,
            required: Boolean(el.required),
            disabled: Boolean(el.disabled),
            readonly: Boolean(el.readOnly),
            frame: frameUrl || null,
            rect: rectOf(el),
            in_form: Boolean(el.form || (scope.closest && scope.closest("form"))),
          });
          continue;
        }
        var role = String(el.getAttribute("role") || "").toLowerCase();
        var buttonLike = tag === "button" || tag === "ion-button" || tag === "ion-router-link" || role === "button" || role === "menuitem" || role === "tab";
        var linkLike = (tag === "a" && el.hasAttribute("href")) || role === "link" || Boolean(el.getAttribute("routerlink"));
        if (!buttonLike && !linkLike) continue;
        var text = clean(el.innerText || el.textContent || el.getAttribute("aria-label") || el.getAttribute("title") || "", 100);
        var hrefRaw = linkLike ? (el.getAttribute("href") || el.getAttribute("routerlink") || "") : "";
        var href = hrefRaw ? safeUrl(hrefRaw) : null;
        var item = {
          tag: tag,
          role: role || (buttonLike ? "button" : "link"),
          text: text || null,
          aria_label: clean(el.getAttribute("aria-label") || el.getAttribute("title") || "", 100) || null,
          type: clean(el.getAttribute("type") || "", 30) || null,
          disabled: Boolean(el.disabled || el.getAttribute("aria-disabled") === "true"),
          href: href ? href.url : null,
          href_path: href ? href.path : null,
          external: Boolean(href && href.external),
          query_params: href ? href.params : [],
          frame: frameUrl || null,
          rect: rectOf(el),
          in_form: Boolean(el.form || (scopeOf(el).closest && scopeOf(el).closest("form"))),
        };
        if (linkLike) out.links.push(item);
        else out.buttons.push(item);
      }
    }
    var result = {
      ok: true,
      url: currentUrl(),
      route: currentRoute(),
      title: clean(document.title || "", 120),
      headings: [],
      fields: [],
      buttons: [],
      links: [],
      forms: [],
    };
    try {
      var headings = document.querySelectorAll("h1, h2, h3, [role=heading]");
      for (var h = 0; h < headings.length && h < 12; h += 1) {
        var heading = clean(headings[h].innerText || headings[h].textContent || "", 100);
        if (heading) result.headings.push(heading);
      }
      var forms = document.querySelectorAll("form");
      for (var f = 0; f < forms.length && f < 20; f += 1) {
        var action = forms[f].getAttribute("action") || "";
        var actionUrl = action ? safeUrl(action) : null;
        result.forms.push({
          id: clean(forms[f].id || "", 60) || null,
          name: clean(forms[f].getAttribute("name") || "", 60) || null,
          method: clean(forms[f].getAttribute("method") || "get", 12).toLowerCase(),
          action: actionUrl ? actionUrl.path : (clean(action, 120).split(/[?#]/)[0] || null),
        });
      }
      collectFrame(document, result, null, 0);
      var frames = document.querySelectorAll("iframe");
      for (var frameIndex = 0; frameIndex < frames.length && frameIndex < 6; frameIndex += 1) {
        try {
          if (frames[frameIndex].contentDocument) {
            var src = safeUrl(frames[frameIndex].src || "");
            collectFrame(frames[frameIndex].contentDocument, result, src ? src.path : "iframe", 0);
          }
        } catch (error) { /* cross-origin frame */ }
      }
      result.fields = result.fields.slice(0, 60);
      result.buttons = result.buttons.slice(0, 80);
      result.links = result.links.slice(0, 100);
      return JSON.stringify(result);
    } catch (error) {
      return JSON.stringify({ ok: false, error: clean(error && (error.message || error), 200) });
    }
  }

  var collectorSource = "(" + collectDomCatalog.toString() + ")()";
  var ValueCallback = Java.use("android.webkit.ValueCallback");
  var CatalogCallback = Java.registerClass({
    name: "com.helioscan.UiCatalogCallback",
    implements: [ValueCallback],
    methods: {
      onReceiveValue: function (value) {
        try {
          var text = String(value == null ? "" : value);
          var parsed = JSON.parse(text);
          if (typeof parsed === "string") parsed = JSON.parse(parsed);
          if (parsed && typeof parsed === "object") emit("webview.dom.catalog", parsed);
          else emit("webview.dom.error", { stage: "parse", value: text.slice(0, 200) });
        } catch (error) {
          emit("webview.dom.error", { stage: "callback", message: String(error && (error.message || error)).slice(0, 240) });
        }
      },
    },
  });

  function inspect(webview, index) {
    var key = "";
    try { key = String(webview.hashCode()); } catch (error) { key = "index:" + index; }
    if (inspected[key]) return false;
    inspected[key] = true;
    var url = "";
    try { url = String(webview.getUrl() || ""); } catch (error) {}
    emit("webview.catalog.attach", { index: index, url: url.replace(/[?#].*$/, "").slice(0, 300) });
    Java.scheduleOnMainThread(function () {
      try {
        var callback = CatalogCallback.$new();
        callbacks.push(callback);
        webview.evaluateJavascript(collectorSource, callback);
      } catch (error) {
        emit("webview.dom.error", { stage: "evaluate", message: String(error && (error.message || error)).slice(0, 240) });
      }
    });
    return true;
  }

  function scan() {
    attempts += 1;
    var found = 0;
    try {
      Java.choose("android.webkit.WebView", {
        onMatch: function (instance) {
          found += 1;
          if (found <= 3) inspect(instance, found);
        },
        onComplete: function () {},
      });
    } catch (error) {
      emit("webview.dom.error", { stage: "choose", message: String(error && (error.message || error)).slice(0, 240) });
    }
    if (found === 0) {
      if (attempts >= 16) emit("webview.catalog.none", { attempts: attempts });
      else setTimeout(scan, 700);
      return;
    }
    if (attempts < 3) setTimeout(scan, 1200);
  }

  emit("webview.catalog.ready", {});
  setTimeout(scan, 900);
});
