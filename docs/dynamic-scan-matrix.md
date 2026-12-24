# Dynamic scan platform matrix

Status: planned, after the current injection-coverage and run-history work.

## Decision

Test dynamic behavior on a small platform matrix rather than a single Android
API level. The matrix is:

1. **Floor pass** — the oldest installed system image that is greater than or
   equal to the app's `minSdkVersion`.
2. **Primary pass** — an image matching `targetSdkVersion` when available,
   otherwise the latest stable image.
3. **Current pass (optional)** — the latest stable image when `targetSdkVersion`
   is below it. Run only differential probes unless time allows a full pass.

## Why

Device API level and `targetSdkVersion` are separate variables:

- Device API level controls platform behavior and mitigations such as user CA
  trust, cleartext traffic defaults, scoped storage, package visibility, and
  pending-intent mutability.
- `targetSdkVersion` controls which compatibility behaviors the app opts into.
  A low-target app can keep legacy behavior while running on a new device.
- WebView is updated independently of the OS and is its own coverage axis.

Testing only the floor overstates legacy exposure and can miss newer
platform-specific issues. Testing only the newest image hides legacy paths and
cannot support a claim about the declared minimum. Neither single pass is enough
for an honest applicability statement.

## Pass depth

| Pass | Required coverage |
| --- | --- |
| Floor | Component exposure, exported providers/activities, deep links, intent redirection, storage, crypto, network security config, WebView settings, and an injection smoke set. |
| Primary | Full UI injection, authentication, network/MITM, attack paths, and dynamic validation. |
| Current | Differential probes only unless a full pass is requested. |

## Reporting

- Record `min_sdk`, `target_sdk`, `compile_sdk`, and `tested_api_levels`.
- Keep findings tied to the platform where they were observed.
- Report "validated on API 34; not tested on API 24" rather than "secure".
- Rank confidence: confirmed on both floor and primary is high; floor-only is a
  legacy-platform range; primary-only is current-platform.
- Never mark a class "not vulnerable" from a single API level.

## Cost controls

- Run cheap manifest, component, storage, crypto, and injection smoke probes on
  every pass.
- Run expensive UI fuzzing and attack-path replay on the primary pass first.
- Promote a probe to the floor or current pass when a finding is
  platform-sensitive or when component accessibility differs.

## Implementation notes

- Read `minSdkVersion` and `targetSdkVersion` from the APK facts already
  collected by the review.
- Select available AVD images and skip the matrix with an explicit reason when
  no image satisfies the floor.
- Store each pass as a separate run in run history so results are comparable
  and removable.
- Add the same oldest/current idea to web scanning: oldest supported browser and
  current browser, plus the target's WebView version for mobile web content.
