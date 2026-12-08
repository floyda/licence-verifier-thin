#!/bin/sh
# Builds the verifier into out/: out/bin/licence-verify and its dependencies in out/lib.
set -eu
cd "$(dirname "$0")"
export UV_CACHE_DIR="${TMPDIR:-/tmp}/uv-cache"
export UV_PYTHON_DOWNLOADS=never
PY="$(command -v python3)"

rm -rf out
mkdir -p out/bin out/lib
req="$(mktemp)"
uv export --frozen --no-dev --no-emit-project --format requirements-txt -o "$req" >/dev/null
uv pip install --python "$PY" --target out/lib --require-hashes --only-binary :all: -r "$req"
rm -f "$req"
cp -R src/licence_verify out/lib/licence_verify
find out/lib -name __pycache__ -type d -prune -exec rm -rf {} +
"$PY" -m compileall -q out/lib >/dev/null

cat > out/bin/licence-verify <<'PYEOF'
#!/usr/bin/env python3
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "lib"))

from licence_verify.cli import main  # noqa: E402

main()
PYEOF
chmod 755 out/bin/licence-verify
