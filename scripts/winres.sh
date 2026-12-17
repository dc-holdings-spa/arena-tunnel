#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-$(git -C "$ROOT" describe --tags --always --dirty 2>/dev/null || echo dev)}"
ARCHS="${2:-amd64}"
GO_WINRES="${GO_WINRES:-go-winres}"
TARGETS="${WINRES_TARGETS:-client server}"
CLIENT_DIR="${WINRES_CLIENT_DIR:-$ROOT/client}"
SERVER_DIR="${WINRES_SERVER_DIR:-$ROOT/server}"

if ! command -v "$GO_WINRES" >/dev/null 2>&1; then
    echo "winres.sh: go-winres not found; install with: go install github.com/tc-hib/go-winres@v0.3.3" >&2
    exit 69
fi

TMP="$(mktemp -d -t arena-tunnel-winres-XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

python3 -I - "$ROOT" "$TMP" "$VERSION" <<'PY'
import json, os, re, sys
root, tmp, raw = sys.argv[1:4]
text = raw[1:] if raw[:1] in ("v", "V") else raw
m = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?", text)
if m:
    nums = [int(m.group(i) or 0) for i in range(1, 5)]
    shown = text
else:
    nums = [0, 0, 0, 0]
    shown = "0.0.0-" + re.sub(r"[^0-9A-Za-z.+-]", "-", text or "dev")
if any(n > 65535 for n in nums):
    sys.exit("winres.sh: version component above 65535: " + raw)
fixed = ".".join(str(n) for n in nums)
for name in ("client", "server"):
    with open(f"{root}/winres/{name}.json", encoding="utf-8") as f:
        doc = json.load(f)
    doc["RT_GROUP_ICON"]["APP"]["0000"] = os.path.relpath(f"{root}/assets/arena.ico", tmp)
    doc["RT_MANIFEST"]["#1"]["0409"]["identity"]["version"] = fixed
    version = doc["RT_VERSION"]["#1"]["0000"]
    version["fixed"] = {"file_version": fixed, "product_version": fixed}
    info = version["info"]["0409"]
    info["FileVersion"] = shown
    info["ProductVersion"] = shown
    with open(f"{tmp}/{name}.json", "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
PY

for target in $TARGETS; do
    case "$target" in
        client) dir="$CLIENT_DIR" ;;
        server) dir="$SERVER_DIR" ;;
        *) echo "winres.sh: unknown target $target" >&2; exit 64 ;;
    esac
    "$GO_WINRES" make --in "$TMP/$target.json" --arch "$ARCHS" --out "$dir/rsrc"
    echo "winres: $target $VERSION -> $(cd "$dir" && ls rsrc_windows_*.syso | tr '\n' ' ')"
done
