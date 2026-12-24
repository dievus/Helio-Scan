Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  function intentSummary(intent) {
    if (!intent) return null;
    try {
      return {
        action: String(intent.getAction() || ''),
        data: String(intent.getDataString() || ''),
        component: intent.getComponent() ? String(intent.getComponent().flattenToShortString()) : null,
        package: String(intent.getPackage() || ''),
        flags: Number(intent.getFlags()) || 0,
      };
    } catch (error) {
      return null;
    }
  }
  function nestedIntents(intent) {
    var nested = [];
    try {
      var extras = intent.getExtras();
      if (!extras) return nested;
      var keys = extras.keySet().toArray();
      for (var index = 0; index < keys.length; index += 1) {
        var key = String(keys[index]);
        try {
          var value = extras.get(key);
          if (value && value.getClass && value.getClass().getName() === 'android.content.Intent') {
            nested.push({ key: key, intent: intentSummary(value) });
          }
        } catch (error) {}
      }
    } catch (error) {}
    return nested;
  }
  function hookLaunch(className, methodName, label) {
    try {
      var Target = Java.use(className);
      var overloads = Target[methodName].overloads;
      for (var index = 0; index < overloads.length; index += 1) {
        (function (overload) {
          overload.implementation = function () {
            try {
              for (var argIndex = 0; argIndex < arguments.length; argIndex += 1) {
                var arg = arguments[argIndex];
                if (arg && arg.getClass && arg.getClass().getName() === 'android.content.Intent') {
                  var nested = nestedIntents(arg);
                  if (nested.length) {
                    emit('intent.redirect', {
                      sink: label,
                      source: intentSummary(arg),
                      nested: nested,
                    });
                  }
                }
              }
            } catch (error) {}
            return overload.apply(this, arguments);
          };
        })(overloads[index]);
      }
    } catch (error) {}
  }

  hookLaunch('android.app.Activity', 'startActivity', 'Activity.startActivity');
  hookLaunch('android.app.Activity', 'startActivityForResult', 'Activity.startActivityForResult');
  hookLaunch('android.content.ContextWrapper', 'startService', 'Context.startService');
  hookLaunch('android.content.ContextWrapper', 'startForegroundService', 'Context.startForegroundService');
  hookLaunch('android.content.ContextWrapper', 'sendBroadcast', 'Context.sendBroadcast');
  hookLaunch('android.app.PendingIntent', 'send', 'PendingIntent.send');

  emit('intent_redirection.ready', {});
});
