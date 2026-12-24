import assert from "node:assert/strict";
import test from "node:test";
import { formatExfiltratedInfo, exfilCaptureKind, exfilPanelLabel, exfilPanelNote } from "../src/exfil-display.js";

test("shows captured UI output instead of the helper callback envelope", () => {
  const text = formatExfiltratedInfo({
    exfil: {
      body: {
        probe: { started: true, component: "com.example/.DiagnosticsActivity", operation: "start_activity" },
        operation: "start_activity",
        mission_id: "FN-08",
        helper_package: "com.helioscan.probe.pabc",
      },
    },
    commands: [
      { argv: ["install", "-r", "-t", "/tmp/helper.apk"], stdout: "Performing Streamed Install\nSuccess\n" },
      { argv: ["shell", "am", "start", "-W", "-n", "com.helioscan.probe.pabc/.ProbeActivity"], stdout: "Starting: Intent { cmp=x }\nStatus: ok\n" },
      { argv: ["shell", "input", "tap", "270", "468"], stdout: "Relevant output:\nPING 127.0.0.1\nuid=10212(u0_a212) gid=10212(u0_a212)\n" },
    ],
  });
  assert.match(text, /uid=10212\(u0_a212\)/);
  assert.doesNotMatch(text, /"started": true/);
});

test("launch-status helper callback is not labelled as target exfiltration", () => {
  const result = {
    exfil: {
      body: {
        probe: {
          started: true,
          component: "com.example.app/.AuthenticationActivity",
          operation: "start_activity",
          resolved_component: "com.example.app/.AuthenticationActivity",
        },
        operation: "start_activity",
        mission_id: "FN-08",
        helper_package: "com.helioscan.probe.pabc",
      },
    },
  };
  assert.equal(exfilCaptureKind(result), "probe_status");
  assert.equal(exfilPanelLabel(result), "Helper callback — probe status only");
  assert.match(exfilPanelNote(result), /No data from the target app was returned/i);
});

test("provider rows remain target data", () => {
  const result = {
    exfil: { body: { operation: "query_provider", probe: { operation: "query_provider", rows: 1, excerpt: "_id=1 | name=Secret" } } },
  };
  assert.equal(exfilCaptureKind(result), "target_data");
  assert.equal(exfilPanelLabel(result), "Target data returned to HelioScan");
});

test("shows readable Binder transaction data for service probes", () => {
  const text = formatExfiltratedInfo({
    exfil: {
      body: {
        operation: "probe_service",
        probe: {
          operation: "probe_service",
          bound: true,
          transactions: [
            { code: 1, data_returned: true, reply_size: 24, reply_excerpt: "....FLAG{sample_aidl_binder}...." },
            { code: 1, data_returned: true, reply_size: 18, reply_excerpt: "....sample-key-1234...." },
          ],
        },
      },
    },
    commands: [],
  });
  assert.match(text, /FLAG\{sample_aidl_binder\}/);
  assert.match(text, /sample-key-1234/);
  assert.doesNotMatch(text, /reply_excerpt/);
});

test("shows provider rows and excerpts for provider probes", () => {
  const text = formatExfiltratedInfo({
    exfil: {
      body: {
        operation: "query_provider",
        probe: { operation: "query_provider", rows: 2, columns: ["_id", "name"], excerpt: "_id=1 | name=Alpha\n_id=2 | name=Beta\n" },
      },
    },
  });
  assert.match(text, /Provider rows=2/);
  assert.match(text, /Alpha/);
});


test("does not show Binder exception messages as returned target data", () => {
  const result = {
    exfil: {
      body: {
        operation: "probe_service",
        probe: {
          operation: "probe_service",
          bound: true,
          descriptor: "androidx.car.app.ICarApp",
          transactions: [
            { code: 2, data_returned: true, exception: "java.lang.IllegalArgumentException: Unknown URI type: 69", reply_excerpt: "........U.n.k.n.o.w.n. .U.R.I. .t.y.p.e.:. .6.9......." },
            { code: 11, data_returned: true, exception: "java.lang.IllegalStateException: Bad magic number for Bundle: 0x49004c", reply_excerpt: "....B.a.d. .m.a.g.i.c. .n.u.m.b.e.r. .f.o.r. .B.u.n.d.l.e.:. .0.x.4.9.0.0.4.c" },
          ],
        },
      },
    },
    commands: [],
  };
  assert.equal(exfilCaptureKind(result), "probe_status");
  assert.equal(exfilPanelLabel(result), "Helper callback — probe status only");
  const text = formatExfiltratedInfo(result);
  assert.match(text, /unknown|rejected|no application data/i);
  assert.doesNotMatch(text, /Bad magic number for Bundle|Unknown URI type/i);
});
