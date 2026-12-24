Java.perform(function () {
  var job = __HELIOSCAN_UI_JOB__;
  var callbacks = [];
  var webviews = [];
  var attempts = 0;
  var completed = 0;
  var targetCount = 0;
  var afterScheduled = false;

  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }

  function captureProbeState() {
    function clean(value, max) {
      return String(value == null ? "" : value).replace(/\s+/g, " ").trim().slice(0, max || 120);
    }
    try {
      var route = (/^https?:$/i.test(location.protocol) ? location.pathname : (location.pathname && location.pathname !== "blank" ? location.pathname : "/")) + (location.hash && /^#\//.test(location.hash) ? location.hash.split("?")[0].slice(0, 120) : "");
      return JSON.stringify({
        ok: true,
        url: /^https?:$/i.test(location.protocol) ? location.origin + location.pathname : "https://app.local" + route,
        route: route,
        title: clean(document.title || "", 120),
        text: String((document.body && document.body.innerText) || document.documentElement.innerText || "").slice(0, 12000),
      });
    } catch (error) {
      return JSON.stringify({ ok: false, message: clean(error && (error.message || error), 160) });
    }
  }

  function runJob(job) {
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
    function safePath(raw) {
      try {
        var url = new URL(String(raw || ""), appBase());
        if (!/^https?:$/i.test(url.protocol)) return null;
        return url.origin === appOrigin() ? url.pathname : url.href.replace(/[?#].*$/, "");
      } catch (error) { return null; }
    }
    function visible(el) {
      try {
        var style = getComputedStyle(el);
        if (!style || style.display === "none" || style.visibility === "hidden") return false;
        var rect = el.getBoundingClientRect();
        return rect.width > 1 && rect.height > 1;
      } catch (error) { return false; }
    }
    function rectOf(el) {
      try {
        var rect = el.getBoundingClientRect();
        return { x: rect.left, y: rect.top, width: rect.width, height: rect.height };
      } catch (error) { return null; }
    }
    function hostOf(el) {
      try { var root = el.getRootNode && el.getRootNode(); return root && root.host ? root.host : null; } catch (error) { return null; }
    }
    function labelOf(el) {
      var direct = el.getAttribute && (el.getAttribute("aria-label") || el.getAttribute("title") || el.getAttribute("placeholder"));
      if (direct) return clean(direct, 100);
      try {
        if (el.labels && el.labels.length) {
          var text = clean(el.labels[0].innerText || el.labels[0].textContent, 100);
          if (text) return text;
        }
      } catch (error) {}
      var host = hostOf(el);
      var scope = host || el;
      try {
        var wrap = scope.closest ? scope.closest("label, ion-item, ion-input, ion-textarea, ion-searchbar, .form-group, .field, .input-wrapper, .item, .form-field") : null;
        if (wrap && wrap !== el) {
          var node = wrap.querySelector ? wrap.querySelector("ion-label, label, .label-text, .label, legend") : null;
          if (node) {
            var inner = clean(node.innerText || node.textContent, 100);
            if (inner && inner.length <= 80) return inner;
          }
          if (wrap.getAttribute) {
            var attr = clean(wrap.getAttribute("label") || wrap.getAttribute("placeholder") || wrap.getAttribute("aria-label") || "", 100);
            if (attr) return attr;
          }
        }
      } catch (error) {}
      return "";
    }
    function walkControls(root, controls, depth) {
      if (!root || depth > 2) return;
      var list = root.querySelectorAll ? root.querySelectorAll("*") : [];
      for (var i = 0; i < list.length && controls.length < 160; i += 1) {
        var el = list[i];
        try { if (el.shadowRoot) walkControls(el.shadowRoot, controls, depth + 1); } catch (error) {}
        var tag = (el.tagName || "").toLowerCase();
        var role = String(el.getAttribute("role") || "").toLowerCase();
        var buttonLike = tag === "button" || tag === "ion-button" || tag === "ion-router-link" || role === "button" || role === "menuitem" || role === "tab";
        var linkLike = (tag === "a" && el.hasAttribute("href")) || role === "link" || Boolean(el.getAttribute("routerlink"));
        if (!buttonLike && !linkLike) continue;
        if (!visible(el)) continue;
        controls.push({
          el: el,
          tag: tag,
          link: linkLike,
          role: role,
          text: clean(el.innerText || el.textContent || el.getAttribute("aria-label") || el.getAttribute("title") || "", 100),
          aria: clean(el.getAttribute("aria-label") || el.getAttribute("title") || "", 100),
          href: linkLike ? clean(el.getAttribute("href") || el.getAttribute("routerlink") || "", 200) : "",
          rect: rectOf(el),
          form: Boolean(el.form),
        });
      }
    }
    function walkFields(root, fields, depth) {
      if (!root || depth > 2) return;
      var list = root.querySelectorAll ? root.querySelectorAll("*") : [];
      for (var i = 0; i < list.length && fields.length < 80; i += 1) {
        var el = list[i];
        try { if (el.shadowRoot) walkFields(el.shadowRoot, fields, depth + 1); } catch (error) {}
        var tag = (el.tagName || "").toLowerCase();
        var editable = false;
        try { editable = Boolean(el.isContentEditable); } catch (error) {}
        if (!(tag === "input" || tag === "textarea" || tag === "select" || editable)) continue;
        if (!visible(el)) continue;
        var type = tag === "input" ? String(el.getAttribute("type") || "text").toLowerCase() : (tag === "textarea" ? "textarea" : (tag === "select" ? "select" : "contenteditable"));
        if (tag === "input" && /^(?:hidden|submit|button|reset|image|checkbox|radio|file)$/i.test(type)) continue;
        var scope = hostOf(el) || el;
        fields.push({
          el: el,
          tag: tag,
          type: type,
          name: clean(el.getAttribute("name") || el.getAttribute("formcontrolname") || "", 80),
          id: clean(el.id || (scope.id ? scope.id : ""), 80),
          label: labelOf(el),
          placeholder: clean(el.getAttribute("placeholder") || (scope.getAttribute && scope.getAttribute("placeholder")) || "", 80),
          rect: rectOf(el),
        });
      }
    }
    function setFieldValue(el, value) {
      try { el.scrollIntoView({ block: "center", inline: "center" }); } catch (error) {}
      try { el.focus(); } catch (error) {}
      try {
        if (el.isContentEditable) {
          el.textContent = String(value);
        } else if ((el.tagName || "").toLowerCase() === "textarea") {
          var textSetter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
          textSetter.call(el, String(value));
        } else if ((el.tagName || "").toLowerCase() === "select") {
          el.value = String(value);
        } else {
          var inputSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
          inputSetter.call(el, String(value));
        }
      } catch (error) {
        try { el.value = String(value); } catch (ignore) {}
      }
      try {
        el.dispatchEvent(new Event("focus", { bubbles: true, composed: true }));
        el.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertText", data: String(value) }));
        el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
        el.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true, composed: true, key: "Enter", code: "Enter" }));
      } catch (error) {
        try { el.dispatchEvent(new Event("input", { bubbles: true })); } catch (ignore) {}
      }
      try { el.dispatchEvent(new Event("blur", { bubbles: true, composed: true })); } catch (error) {}
    }
    function findSubmit(field, controls) {
      var submitPattern = /^(?:search|find|go|fetch|preview|load|submit|send|open|login|log.?in|sign.?in|continue|next|ok|scan|apply|signup|register|recover|reset|verify|check|lookup|enter)$/i;
      var destructive = /delete|remove|logout|sign out|cancel|uninstall|clear|wipe|erase|pay|purchase|buy|subscribe|donate|checkout|share|upload|call|dial/i;
      var frect = field.rect || rectOf(field.el);
      var best = null;
      var bestScore = Infinity;
      for (var i = 0; i < controls.length; i += 1) {
        var item = controls[i];
        if (item.link && !submitPattern.test(item.text || item.aria || "")) continue;
        var label = clean(item.text || item.aria || "", 100);
        if (!label || destructive.test(label)) continue;
        if (!submitPattern.test(label) && !/search|submit|sign in|log in|login/i.test(label)) continue;
        if (!item.rect || !frect) { best = best || item; continue; }
        var cy = item.rect.y + item.rect.height / 2;
        var fy = frect.y + frect.height / 2;
        var fh = Math.max(1, frect.height);
        var sameRow = Math.abs(cy - fy) <= Math.max(fh, 120);
        var below = cy > frect.y + frect.height && cy - (frect.y + frect.height) <= 280;
        if (!sameRow && !below) continue;
        var side = sameRow && (item.rect.x >= frect.x + frect.width - 20 || item.rect.x + item.rect.width <= frect.x + 20)
          ? Math.min(Math.abs(item.rect.x - (frect.x + frect.width)), Math.abs(frect.x - (item.rect.x + item.rect.width)))
          : Math.abs((item.rect.x + item.rect.width / 2) - (frect.x + frect.width / 2));
        var score = (sameRow ? 0 : 300) + Math.abs(cy - fy) * 2 + side;
        if (score < bestScore) { bestScore = score; best = item; }
      }
      return best;
    }
    function frameText() {
      try { return String((document.body && document.body.innerText) || document.documentElement.innerText || "").slice(0, 12000); } catch (error) { return ""; }
    }
    try {
      if (job.action === "click" || job.action === "navigate") {
        var controls = [];
        walkControls(document, controls, 0);
        var target = null;
        if (job.link_index != null && controls[job.link_index]) target = controls[job.link_index];
        if (!target) {
          for (var i = 0; i < controls.length; i += 1) {
            var item = controls[i];
            if (!item.link) continue;
            if (job.href && safePath(item.href) === safePath(job.href)) { target = item; break; }
            if (job.text && (item.text === job.text || item.aria === job.text)) { target = item; break; }
          }
        }
        if (!target) return JSON.stringify({ ok: false, reason: "link_not_found", route: currentRoute() });
        try { target.el.scrollIntoView({ block: "center" }); } catch (error) {}
        try { target.el.click(); } catch (error) { return JSON.stringify({ ok: false, reason: "click_failed", message: clean(error && (error.message || error), 160) }); }
        return JSON.stringify({ ok: true, action: "click", text: target.text || target.aria || null, href: safePath(target.href), route: currentRoute() });
      }
      if (job.action === "back") {
        history.back();
        return JSON.stringify({ ok: true, action: "back", route: currentRoute() });
      }
      if (job.action === "route") {
        var route = String(job.path || "");
        if (!route || route.charAt(0) !== "/" || /^\/\//.test(route)) {
          return JSON.stringify({ ok: false, reason: "invalid_route", route: currentRoute() });
        }
        try {
          history.pushState({}, "", route);
          window.dispatchEvent(new PopStateEvent("popstate", { state: null }));
          return JSON.stringify({ ok: true, action: "route", route: currentRoute(), requested: route });
        } catch (error) {
          return JSON.stringify({ ok: false, reason: "route_failed", message: clean(error && (error.message || error), 160), route: currentRoute() });
        }
      }
      var fields = [];
      walkFields(document, fields, 0);
      var field = null;
      if (job.field && job.field.dom_index != null && fields[job.field.dom_index]) field = fields[job.field.dom_index];
      if (!field && job.field) {
        for (var fi = 0; fi < fields.length; fi += 1) {
          var candidate = fields[fi];
          if (job.field.name && candidate.name === job.field.name) { field = candidate; break; }
          if (job.field.id && candidate.id === job.field.id) { field = candidate; break; }
          if (job.field.placeholder && candidate.placeholder === job.field.placeholder) { field = candidate; break; }
          if (job.field.label && candidate.label === job.field.label) { field = candidate; break; }
        }
      }
      if (!field) return JSON.stringify({ ok: false, reason: "field_not_found", route: currentRoute(), field_count: fields.length });
      var controls = [];
      walkControls(document, controls, 0);
      var submit = findSubmit(field, controls);
      setFieldValue(field.el, job.payload && job.payload.value != null ? job.payload.value : "");
      var submitted = false;
      var submitLabel = null;
      try {
        var owningForm = field.el.form || (hostOf(field.el) && hostOf(field.el).closest ? hostOf(field.el).closest("form") : null);
        // The injection probe intentionally exercises server-side handling.
        // Native HTML5 validation (for example type=email rejecting a SQL
        // payload) would otherwise prevent the form from submitting at all.
        if (owningForm) {
          try { owningForm.noValidate = true; } catch (error) {}
        }
        if (submit) {
          submitted = true;
          submitLabel = submit.text || submit.aria || null;
          try { submit.el.scrollIntoView({ block: "center" }); } catch (error) {}
          submit.el.click();
        } else {
          var form = owningForm;
          if (form) {
            submitted = true;
            submitLabel = "form.requestSubmit";
            if (typeof form.requestSubmit === "function") form.requestSubmit();
            else form.submit();
          } else {
            submitted = true;
            submitLabel = "enter";
            field.el.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true, composed: true, key: "Enter", code: "Enter", keyCode: 13 }));
            field.el.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true, composed: true, key: "Enter", code: "Enter", keyCode: 13 }));
          }
        }
      } catch (error) {}
      return JSON.stringify({
        ok: true,
        action: "probe",
        route: currentRoute(),
        url: /^https?:$/i.test(location.protocol) ? location.origin + location.pathname : "https://app.local" + currentRoute(),
        field: {
          dom_index: fields.indexOf(field),
          tag: field.tag,
          type: field.type,
          name: field.name || null,
          id: field.id || null,
          placeholder: field.placeholder || null,
          label: field.label || null,
        },
        submitted: submitted,
        submit_label: submitLabel,
        title: clean(document.title || "", 120),
        text: frameText(),
        route_after: currentRoute(),
        wait_ms: Number(job.wait_ms) || 1200,
      });
    } catch (error) {
      return JSON.stringify({ ok: false, reason: "exception", message: clean(error && (error.message || error), 200) });
    }
  }

  var jobSource = "(" + runJob.toString() + ")(" + JSON.stringify(job).replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029") + ")";
  var ValueCallback = Java.use("android.webkit.ValueCallback");
  var ProbeCallback = Java.registerClass({
    name: "com.helioscan.UiProbeCallback",
    implements: [ValueCallback],
    methods: {
      onReceiveValue: function (value) {
        completed += 1;
        try {
          var text = String(value == null ? "" : value);
          var parsed = JSON.parse(text);
          if (typeof parsed === "string") parsed = JSON.parse(parsed);
          if (parsed && typeof parsed === "object") {
            parsed.job_id = job.id || null;
            emit("webview.ui.probe", parsed);
            if (parsed.action === "probe" && parsed.ok && !afterScheduled) {
              afterScheduled = true;
              var waitMs = Math.min(8000, Math.max(500, Number(parsed.wait_ms) || 1200));
              var captureSource = "(" + captureProbeState.toString() + ")()";
              setTimeout(function () {
                webviews.slice(0, 3).forEach(function (webview, index) {
                  try {
                    Java.scheduleOnMainThread(function () {
                      try {
                        var afterCallback = AfterCallback.$new();
                        callbacks.push(afterCallback);
                        webview.evaluateJavascript(captureSource, afterCallback);
                      } catch (error) {}
                    });
                  } catch (error) {}
                });
              }, waitMs);
            }
          } else emit("webview.ui.probe.error", { job_id: job.id || null, stage: "parse" });
        } catch (error) {
          emit("webview.ui.probe.error", { job_id: job.id || null, stage: "callback", message: String(error && (error.message || error)).slice(0, 240) });
        }
      },
    },
  });

  var AfterCallback = Java.registerClass({
    name: "com.helioscan.UiProbeAfterCallback",
    implements: [ValueCallback],
    methods: {
      onReceiveValue: function (value) {
        try {
          var text = String(value == null ? "" : value);
          var parsed = JSON.parse(text);
          if (typeof parsed === "string") parsed = JSON.parse(parsed);
          if (parsed && typeof parsed === "object") {
            parsed.job_id = job.id || null;
            emit("webview.ui.probe.after", parsed);
          }
        } catch (error) {
          emit("webview.ui.probe.error", { job_id: job.id || null, stage: "after_callback", message: String(error && (error.message || error)).slice(0, 240) });
        }
      },
    },
  });

  function inspect(webview, index) {
    webviews.push(webview);
    var url = "";
    try { url = String(webview.getUrl() || ""); } catch (error) {}
    Java.scheduleOnMainThread(function () {
      try {
        var callback = ProbeCallback.$new();
        callbacks.push(callback);
        webview.evaluateJavascript(jobSource, callback);
      } catch (error) {
        emit("webview.ui.probe.error", { job_id: job.id || null, stage: "evaluate", message: String(error && (error.message || error)).slice(0, 240) });
      }
    });
  }

  function scan() {
    attempts += 1;
    targetCount = 0;
    try {
      Java.choose("android.webkit.WebView", {
        onMatch: function (instance) {
          targetCount += 1;
          if (targetCount <= 3) inspect(instance, targetCount);
        },
        onComplete: function () {},
      });
    } catch (error) {
      emit("webview.ui.probe.error", { job_id: job.id || null, stage: "choose", message: String(error && (error.message || error)).slice(0, 240) });
    }
    if (targetCount === 0 && attempts < 10) setTimeout(scan, 600);
    else if (targetCount === 0) emit("webview.ui.probe.none", { job_id: job.id || null, attempts: attempts });
  }

  emit("webview.ui.probe.ready", { job_id: job.id || null, action: job.action || "probe" });
  setTimeout(scan, 700);
});
