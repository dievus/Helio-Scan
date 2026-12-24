/*
 * pairipfix.js - Frida self-test harness (single-file payload)
 * ------------------------------------------------------------
 * For YOUR OWN app. Verifies two things and logs everything:
 *
 *   1. What the app sees for "installer" / "install-source" metadata,
 *      before and after the spoof hooks are installed.
 *   2. Whether a Pairip license check (V2 or V3) is present in the
 *      process, and whether/when it actually fires.
 *
 * HOW TO USE
 *   1. ADB/Tools -> FRIDA tab. Make sure the top bar says FRIDA is ON.
 *   2. Package: your app's package name.
 *   3. "UPLOAD CUSTOM PAYLOAD" -> Choose File -> this file.
 *   4. Mode: Single script. Click "Run script".
 *   5. Watch the session log for lines starting with [pairipfix].
 *
 * Design notes
 *   - Every hook is best-effort: failures are logged, never thrown,
 *     so a missing class on an older API is just a log line.
 *   - If the dashboard ATTACHES to an already-running app, the app's
 *     startup code (and any early Pairip check) has already run. Kill
 *     and re-launch the app, or prefer a spawn-based run, if you see
 *     "setup complete" but no "validateResponse" lines.
 */

var CONFIG = {
    TARGET_PACKAGE: null,      // null = auto-detect from the current process
    SPOOF_INSTALLER: true,     // rewrite installer / install-source answers
    // Hook ApplicationPackageManager.getInstallSourceInfo and rewrite the
    // returned object's fields. This has to call the original method, which
    // on ARM64 apps under an x86_64 ARM-translation image can crash ART's GC
    // (ReferenceMapVisitor) when it lands on the frida agent stack. The
    // InstallSourceInfo getters already return spoofed values, so this is
    // disabled by default.
    HOOK_GET_INSTALL_SOURCE_INFO: false,
    HOOK_PAIRIP: true,         // suppress Pairip license validation
    VERBOSE: true,             // log every intercepted call
    WATCH_CLASSLOADER: true    // catch Pairip classes loaded after startup
};

function log(msg) {
    console.log("[pairipfix] " + msg);
}

function vlog(msg) {
    if (CONFIG.VERBOSE) log(msg);
}

function emit(payload) {
    try { send(payload); } catch (e) { /* send unavailable */ }
}

var installPairipfixHooks = function () {

    var PLAY_STORE = "com.android.vending";
    var PACKAGE_SOURCE_STORE = 1;

    try {
        PACKAGE_SOURCE_STORE =
            Java.use("android.content.pm.PackageInstaller").PACKAGE_SOURCE_STORE.value;
    } catch (e) {
        log("PackageInstaller.PACKAGE_SOURCE_STORE not present (pre-API 34?) - using 1");
    }

    /* ------------------------------------------------------------------
     * Who are we?
     * ---------------------------------------------------------------- */
    var APP = CONFIG.TARGET_PACKAGE || null;

    function resolveAppPackage() {
        if (APP) return APP;
        try {
            APP = Java.use("android.app.ActivityThread").currentPackageName();
        } catch (e) { /* application not attached yet */ }
        if (!APP) {
            try {
                var current = Java.use("android.app.ActivityThread").currentApplication();
                if (current) APP = current.getPackageName();
            } catch (e) { /* application not attached yet */ }
        }
        return APP;
    }

    resolveAppPackage();
    var sdk = "?";
    try { sdk = String(Java.use("android.os.Build$VERSION").SDK_INT.value); } catch (e) {}
    log("package = " + (APP || "<pending>") + " | SDK = " + sdk + " | PLAY_STORE = " + PLAY_STORE);

    function isOwn(pkg) {
        var app = resolveAppPackage();
        return !app || pkg === app;
    }

    function safeCall(obj, method) {
        try {
            var v = obj[method]();
            return v === null ? "null" : String(v);
        } catch (e) { return "<unavailable>"; }
    }

    /* ------------------------------------------------------------------
     * Baseline: what does the app see BEFORE we hook anything?
     * Useful to compare against the "after hooks" line near the end.
     * ---------------------------------------------------------------- */
    if (APP) {
        try {
            var app0 = Java.use("android.app.ActivityThread").currentApplication();
            if (!app0) {
                log("baseline skipped: application not attached yet");
            } else {
                var pm0 = app0.getPackageManager();
                log("baseline getInstallerPackageName = " +
                    safeCall(function () {
                        return pm0.getInstallerPackageName(APP);
                    }, "getInstallerPackageName"));
                try {
                    var info0 = pm0.getInstallSourceInfo(APP);
                    log("baseline installSource: installing=" + safeCall(info0, "getInstallingPackageName") +
                        " initiating=" + safeCall(info0, "getInitiatingPackageName") +
                        " originating=" + safeCall(info0, "getOriginatingPackageName") +
                        " packageSource=" + safeCall(info0, "getPackageSource"));
                } catch (e) {
                    log("getInstallSourceInfo baseline unavailable (pre-API 30?): " + e);
                }
            }
        } catch (e) {
            log("baseline read failed: " + e);
        }
    }

    var stats = { apm: 0, isi: 0, pairip: 0 };

    /* ------------------------------------------------------------------
     * 1. Installer / install-source spoof
     *    Same effect as the Xposed module's hookInstallerChecks().
     * ---------------------------------------------------------------- */
    function spoofInfo(info) {
        try { info.mInstallingPackageName.value  = PLAY_STORE; } catch (e) {}
        try { info.mInitiatingPackageName.value  = PLAY_STORE; } catch (e) {}
        try { info.mOriginatingPackageName.value = PLAY_STORE; } catch (e) {}
        try { info.mPackageSource.value = PACKAGE_SOURCE_STORE; } catch (e) {}
    }

    if (CONFIG.SPOOF_INSTALLER) {
        try {
            var APM = Java.use("android.app.ApplicationPackageManager");

            var oInstaller = APM.getInstallerPackageName.overload("java.lang.String");
            oInstaller.implementation = function (pkg) {
                if (isOwn(pkg)) {
                    vlog("getInstallerPackageName(" + pkg + ") -> " + PLAY_STORE);
                    return PLAY_STORE;
                }
                return oInstaller.call(this, pkg);
            };
            stats.apm++;

            var oSourceInfo = APM.getInstallSourceInfo.overload("java.lang.String");
            if (CONFIG.HOOK_GET_INSTALL_SOURCE_INFO) {
                oSourceInfo.implementation = function (pkg) {
                    var info = oSourceInfo.call(this, pkg);
                    if (isOwn(pkg) && info !== null) {
                        spoofInfo(info);
                        vlog("getInstallSourceInfo(" + pkg + ") -> fields rewritten");
                    }
                    return info;
                };
                stats.apm++;
            } else {
                log("getInstallSourceInfo hook disabled (getters still spoofed)");
            }

            log("ApplicationPackageManager hooks installed (" + stats.apm + ")");
        } catch (e) {
            log("ApplicationPackageManager hooks failed: " + e);
        }

        try {
            var ISI = Java.use("android.content.pm.InstallSourceInfo");
            ["getInstallingPackageName",
             "getInitiatingPackageName",
             "getOriginatingPackageName"].forEach(function (name) {
                try {
                    var ov = ISI[name].overload();
                    ov.implementation = function () { return PLAY_STORE; };
                    stats.isi++;
                    vlog("hooked InstallSourceInfo." + name);
                } catch (e) {
                    log("InstallSourceInfo." + name + " not hookable: " + e);
                }
            });

            try {
                var ovPs = ISI.getPackageSource.overload();
                ovPs.implementation = function () { return PACKAGE_SOURCE_STORE; };
                stats.isi++;
                vlog("hooked InstallSourceInfo.getPackageSource -> " + PACKAGE_SOURCE_STORE);
            } catch (e) {
                log("InstallSourceInfo.getPackageSource absent (expected below API 34)");
            }
        } catch (e) {
            log("InstallSourceInfo class unavailable: " + e);
        }
    }

    /* ------------------------------------------------------------------
     * 2. Pairip license check
     *    V2: com.pairip.licensecheck.*
     *    V3: com.pairip.licensecheck3.* (LicenseClientV3)
     *    Hooks must succeed BEFORE the check runs. The ClassLoader
     *    watcher below covers classes that are loaded/initialised late.
     * ---------------------------------------------------------------- */
    function bundleKeys(b) {
        try {
            var arr = b.keySet().toArray();
            var out = [];
            for (var i = 0; i < arr.length; i++) out.push(String(arr[i]));
            return out.join(",");
        } catch (e) { return null; }
    }

    var done = {};
    var pairipAnnounced = false;
    var suppressedNotices = {};

    function announceLicenseSuppressed(kind) {
        var key = String(kind || "license");
        if (suppressedNotices[key]) return;
        suppressedNotices[key] = true;
        emit({ type: "pairip.licenseSuppressed", method: key, package: resolveAppPackage() || APP || "unknown" });
    }

    function hookLicenseClientFlow(className, tag) {
        if (done[className + ":flow"]) return 0;
        var C;
        try {
            C = Java.use(className);
        } catch (e) {
            return 0;
        }
        var n = 0;
        function hookMethod(name, implementation) {
            try {
                if (!C[name] || !C[name].overloads) return;
                C[name].overloads.forEach(function (ov) {
                    try {
                        ov.implementation = implementation;
                        n++;
                    } catch (e) {
                        log(tag + " " + name + " hook failed: " + e);
                    }
                });
            } catch (e) {
                log(tag + " " + name + " lookup failed: " + e);
            }
        }
        hookMethod("checkLicense", function () {
            announceLicenseSuppressed("checkLicense");
            vlog(tag + " LicenseClient.checkLicense -> suppressed");
        });
        hookMethod("initializeLicenseCheck", function () {
            announceLicenseSuppressed("initializeLicenseCheck");
            vlog(tag + " LicenseClient.initializeLicenseCheck -> suppressed");
        });
        hookMethod("performLocalInstallerCheck", function () {
            announceLicenseSuppressed("performLocalInstallerCheck");
            vlog(tag + " LicenseClient.performLocalInstallerCheck -> true");
            return true;
        });
        hookMethod("handleError", function () {
            announceLicenseSuppressed("handleError");
            vlog(tag + " LicenseClient.handleError -> suppressed");
        });
        hookMethod("startErrorDialogActivity", function () {
            announceLicenseSuppressed("startErrorDialogActivity");
            vlog(tag + " LicenseClient.startErrorDialogActivity -> suppressed");
        });
        hookMethod("startPaywallActivity", function () {
            announceLicenseSuppressed("startPaywallActivity");
            vlog(tag + " LicenseClient.startPaywallActivity -> suppressed");
        });
        if (n > 0) {
            done[className + ":flow"] = true;
            log(tag + " LicenseClient flow hooks installed (" + n + ")");
        }
        return n;
    }

    function hookValidate(className, tag) {
        if (done[className]) return 0;
        try {
            var C = Java.use(className);
            var n = 0;
            C.validateResponse.overloads.forEach(function (ov) {
                try {
                    ov.implementation = function () {
                        var keys = null;
                        try { keys = bundleKeys(arguments[0]); } catch (e) {}
                        emit({ type: "pairip.validatorSuppressed", package: APP });
                        vlog(tag + " validateResponse reached" +
                             (keys ? " keys=[" + keys + "]" : "") +
                             " -> returning normally");
                    };
                    n++;
                } catch (e) {
                    log(tag + " overload hook failed: " + e);
                }
            });
            if (n > 0) {
                done[className] = true;
                log(tag + " ResponseValidator hooked (" + n + " overload(s))");
            }
            return n;
        } catch (e) {
            return 0;
        }
    }

    function hookProcessResponse(className, tag) {
        if (done[className]) return 0;
        try {
            var C = Java.use(className);
            var n = 0;
            C.processResponse.overloads.forEach(function (ov) {
                var sig = null;
                try {
                    sig = ov.argumentTypes.map(function (t) {
                        return t.className;
                    }).join(",");
                } catch (e) {}
                if (sig !== "int,android.os.Bundle") return;
                try {
                    ov.implementation = function (code, bundle) {
                        emit({ type: "pairip.licenseSuppressed", code: code, package: APP });
                        vlog(tag + " processResponse code=" + code + " -> re-calling with 0");
                        return ov.call(this, 0, bundle);
                    };
                    n++;
                } catch (e) {
                    log(tag + " processResponse hook failed: " + e);
                }
            });
            if (n > 0) {
                done[className] = true;
                log(tag + " LicenseClient.processResponse hooked (" + n + ")");
            }
            return n;
        } catch (e) {
            return 0;
        }
    }

    function ensurePairip() {
        if (!CONFIG.HOOK_PAIRIP) return 0;
        var n = 0;
        n += hookValidate("com.pairip.licensecheck.ResponseValidator", "V2");
        n += hookValidate("com.pairip.licensecheck.LicenseResponseHelper", "V2");
        n += hookProcessResponse("com.pairip.licensecheck.LicenseClient", "V2");
        n += hookLicenseClientFlow("com.pairip.licensecheck.LicenseClient", "V2");
        n += hookValidate("com.pairip.licensecheck3.ResponseValidator", "V3");
        n += hookProcessResponse("com.pairip.licensecheck3.LicenseClientV3", "V3");
        n += hookLicenseClientFlow("com.pairip.licensecheck3.LicenseClientV3", "V3");
        stats.pairip = n;
        if (n > 0 && !pairipAnnounced) {
            pairipAnnounced = true;
            emit({ type: "pairip.hooksInstalled", hooks: n, package: resolveAppPackage() || APP || "unknown" });
        }
        return n;
    }

    if (ensurePairip() === 0) {
        log("no Pairip V2/V3 classes visible yet - relying on ClassLoader watcher");
    }

    /* ------------------------------------------------------------------
     * 3. ClassLoader watcher
     *    If Pairip code arrives in a late-loaded dex, hook it on arrival.
     * ---------------------------------------------------------------- */
    if (CONFIG.WATCH_CLASSLOADER) {
        var watched = {};
        try {
            var CL = Java.use("java.lang.ClassLoader");
            var loadClass = CL.loadClass.overload("java.lang.String");
            loadClass.implementation = function (name) {
                var cls = loadClass.call(this, name);
                if (name && name.indexOf("com.pairip.") === 0 && !watched[name]) {
                    watched[name] = true;
                    log("observed class load: " + name);
                    ensurePairip();
                    if (name === "com.pairip.application.Application") {
                        setTimeout(function () {
                            try { Java.perform(function () { ensurePairip(); resolveAppPackage(); }); } catch (e) { /* ignore */ }
                        }, 0);
                    }
                }
                return cls;
            };
            log("ClassLoader.loadClass watcher active");
        } catch (e) {
            log("ClassLoader watcher failed: " + e);
        }
    }

    /* ------------------------------------------------------------------
     * 4. Post-hook sanity check: does the app now see the spoof?
     * ---------------------------------------------------------------- */
    if (CONFIG.SPOOF_INSTALLER) {
        try {
            var app1 = Java.use("android.app.ActivityThread").currentApplication();
            var appPackage = resolveAppPackage();
            if (!app1 || !appPackage) {
                log("post-hook check skipped: application not attached yet");
            } else {
                var pm1 = app1.getPackageManager();
                log("after hooks getInstallerPackageName(" + appPackage + ") = " +
                    String(pm1.getInstallerPackageName(appPackage)));
            }
        } catch (e) {
            log("post-hook check failed: " + e);
        }
    }

    log("setup complete | apm=" + stats.apm + " isi=" + stats.isi + " pairip=" + stats.pairip);
};

// Install synchronously before Frida resumes the spawned process. If we wait
// for Java.perform to schedule on the main thread, Application.attachBaseContext
// can run PairIP LicenseClient.checkLicense before our hooks exist.
if (typeof Java.performNow === "function") {
    Java.performNow(installPairipfixHooks);
} else {
    Java.perform(installPairipfixHooks);
}
