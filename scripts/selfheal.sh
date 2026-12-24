#!/bin/sh
set -u
PROJECT="${COMPOSE_PROJECT_NAME:-helio-scan}"
PGUSER="${POSTGRES_USER:-helioscan}"
PGDB="${POSTGRES_DB:-helioscan}"
while true; do
  # Recover a review runner whose emulator was stopped/stuck mid-start. The
  # health endpoint can report ready=false and booting=false while the device
  # is still leased to a review (for example after a stop/start race). The
  # container itself is "running", so plain container checks miss this and the
  # scan remains at waiting_for_device until a human restarts it.
  for runner in $(docker ps --format '{{.Names}}' --filter label=helioscan.android_runner=true 2>/dev/null); do
    health=$(docker exec "$runner" sh -lc 'curl -fsS --max-time 4 http://127.0.0.1:8080/health' 2>/dev/null || true)
    [ -n "$health" ] || continue
    case "$health" in *'"ready":true'*) continue ;; esac
    case "$health" in *'"booting":true'*) continue ;; esac
    case "$health" in *'"suite_active":true'*) continue ;; esac
    case "$health" in *'"active_runs":'[1-9]*) continue ;; esac
    case "$health" in *'"device_review_id":"'*) ;; *) continue ;; esac
    uptime=$(printf '%s' "$health" | sed -n 's/.*"uptime_seconds":\([0-9][0-9]*\).*/\1/p')
    [ -n "$uptime" ] || uptime=0
    if [ "$uptime" -ge 60 ]; then
      echo "[selfheal] $runner is leased but neither ready nor booting for ${uptime}s; restarting runner"
      docker restart "$runner" >/dev/null 2>&1 || true
    fi
  done
  # Never rotate containers while a scan is queued, running, or paused.
  # A paused Android scan still holds its emulator. Recreating the API or
  # runner mid-scan discards in-flight state.
  busy=$(docker exec "${PROJECT}-postgres-1" psql -U "${PGUSER}" -d "${PGDB}" -t -A \
    -c "select count(*) from reviews where status in ('queued','running') or data->'android_scan'->>'status' in ('queued','running','paused') or data->'web_scan'->>'status' = 'running';" 2>/dev/null | tr -d '\r' || true)
  if [ -n "$busy" ] && [ "$busy" != "0" ]; then
    echo "[selfheal] $busy scan(s) active; skipping container recreation"
    sleep 30
    continue
  fi
  # The Android runner is a long-lived service without a host bind mount. If
  # the Docker daemon or host restarts, it can be left stopped and every
  # "Open device" request fails until it is started again.
  runner_running=$(docker inspect -f '{{.State.Running}}' "${PROJECT}-android-runner-1" 2>/dev/null || true)
  if [ "$runner_running" != "true" ]; then
    echo "[selfheal] android-runner is not running; starting it"
    if ! docker start "${PROJECT}-android-runner-1" >/dev/null 2>&1; then
      secret=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/run/secrets/opencode-auth.json"}}{{.Source}}{{end}}{{end}}' "${PROJECT}-api-1" 2>/dev/null || true)
      if [ -n "$secret" ]; then
        export OPENCODE_AUTH_FILE="$secret"
      fi
      docker compose up -d --no-deps android-runner || true
      unset OPENCODE_AUTH_FILE
    fi
  fi
  # Web is recreated from the host: its certs bind mount is relative and
  # would resolve inside this container when selfheal runs compose.
  for spec in "api:helio-scan-server:local" "worker:helio-scan-server:local" "android-runner:helio-scan-android-runner:latest"; do
    service=${spec%%:*}
    image=${spec#*:}
    expected=$(docker inspect -f '{{.Id}}' "$image" 2>/dev/null || true)
    actual=$(docker inspect -f '{{.Image}}' "${PROJECT}-${service}-1" 2>/dev/null || true)
    if [ -n "$expected" ] && [ -n "$actual" ] && [ "$expected" != "$actual" ]; then
      echo "[selfheal] $service image is stale; recreating"
      # Compose resolves relative secret paths inside this container. Reuse the
      # host path already mounted into an existing service so the daemon can
      # bind it, instead of /project/opencode-auth.json which does not exist on
      # the host.
      secret=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/run/secrets/opencode-auth.json"}}{{.Source}}{{end}}{{end}}' "${PROJECT}-worker-1" 2>/dev/null || true)
      if [ -z "$secret" ]; then
        secret=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/run/secrets/opencode-auth.json"}}{{.Source}}{{end}}{{end}}' "${PROJECT}-api-1" 2>/dev/null || true)
      fi
      if [ -n "$secret" ]; then
        export OPENCODE_AUTH_FILE="$secret"
      fi
      if ! docker compose config >/dev/null 2>&1; then
        echo "[selfheal] compose config is invalid for $service; skipping recreation"
        unset OPENCODE_AUTH_FILE
        continue
      fi
      docker compose up -d --no-deps --force-recreate "$service" || true
      unset OPENCODE_AUTH_FILE
    fi
  done
  sleep 30
done
