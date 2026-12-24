Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  var FLAG_IMMUTABLE = 0x04000000;
  var FLAG_MUTABLE = 0x02000000;

  function describe(intent) {
    var out = { action: '', component: '', data: '', packageName: '', extras: '' };
    try { out.action = String(intent.getAction() || ''); } catch (error) {}
    try { out.component = String(intent.getComponent() || ''); } catch (error) {}
    try { out.data = String(intent.getData() || ''); } catch (error) {}
    try { out.packageName = String(intent.getPackage() || ''); } catch (error) {}
    try {
      var extras = intent.getExtras();
      if (extras) out.extras = String(extras.toString()).slice(0, 300);
    } catch (error) {}
    return out;
  }

  try {
    var PendingIntent = Java.use('android.app.PendingIntent');
    ['getActivity', 'getActivities', 'getService', 'getForegroundService', 'getBroadcast'].forEach(function (name) {
      try {
        PendingIntent[name].overloads.forEach(function (overload) {
          overload.implementation = function () {
            var args = Array.prototype.slice.call(arguments);
            var flags = 0;
            for (var index = args.length - 1; index >= 0; index -= 1) {
              if (typeof args[index] === 'number') { flags = args[index]; break; }
            }
            var intent = null;
            for (var index = 0; index < args.length; index += 1) {
              var value = args[index];
              if (!value || typeof value !== 'object') continue;
              try {
                if (value.$className && String(value.$className()).indexOf('Intent') >= 0) { intent = value; break; }
              } catch (error) {}
            }
            var details = intent ? describe(intent) : { action: '', component: '', data: '', packageName: '', extras: '' };
            var immutable = (flags & FLAG_IMMUTABLE) !== 0;
            var mutable = (flags & FLAG_MUTABLE) !== 0 || !immutable;
            emit('pendingIntent.create', {
              factory: name,
              flags: flags,
              mutable: mutable,
              immutable: immutable,
              action: details.action,
              component: details.component,
              data: details.data,
              packageName: details.packageName,
              extras: details.extras,
            });
            return overload.call(this, ...args);
          };
        });
      } catch (error) {}
    });
  } catch (error) {}

  emit('pendingIntent.ready', {});
});
