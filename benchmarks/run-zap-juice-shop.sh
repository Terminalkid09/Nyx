#!/usr/bin/env bash
# Run the official ZAP baseline against Juice Shop and store the raw report.
# This is a passive baseline, not an active SQLi/XSS comparison.
#
# ZAP_MODE=full runs the official active full scan instead. The two modes
# answer different questions; never compare their alert counts as if they were
# the same measurement.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/benchmarks/results"
mkdir -p "$OUT"

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required" >&2
  exit 1
fi

if ! curl -fsS -o /dev/null --max-time 5 http://127.0.0.1:3000/; then
  echo "Juice Shop is not reachable on http://127.0.0.1:3000" >&2
  echo "Start it with: docker run -d --name nyx-juice -p 3000:3000 bkimminich/juice-shop" >&2
  exit 1
fi

MODE="${ZAP_MODE:-baseline}"
case "$MODE" in
  baseline|full) ;;
  *) echo "ZAP_MODE must be baseline or full" >&2; exit 2 ;;
esac

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    TARGET="http://host.docker.internal:3000"
    NET_ARGS=()
    # Docker on Windows wants C:/..., not the MSYS /c/... path.
    OUT_DOCKER="$(cd "$OUT" && pwd -W)"
    ;;
  Darwin)
    TARGET="http://host.docker.internal:3000"
    NET_ARGS=()
    OUT_DOCKER="$OUT"
    ;;
  *)
    TARGET="http://127.0.0.1:3000"
    NET_ARGS=(--network host)
    OUT_DOCKER="$OUT"
    ;;
esac

if [ "$MODE" = "full" ]; then
  docker run --rm "${NET_ARGS[@]}" \
    -v "$OUT_DOCKER:/zap/wrk:rw" \
    ghcr.io/zaproxy/zaproxy:stable \
    zap-full-scan.py -t "$TARGET" -J zap-juice-full.json -r zap-juice-full.html
  echo "ZAP full report: $OUT/zap-juice-full.json"
else
  docker run --rm "${NET_ARGS[@]}" \
    -v "$OUT_DOCKER:/zap/wrk:rw" \
    ghcr.io/zaproxy/zaproxy:stable \
    zap-baseline.py -I -t "$TARGET" -J zap-juice.json -r zap-juice.html
  echo "ZAP baseline report: $OUT/zap-juice.json"
fi
