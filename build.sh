#!/bin/sh
# Build the verifier into out/: the program, plus its locked dependencies, standing alone.
set -eu
export UV_CACHE_DIR="${UV_CACHE_DIR:-/tmp/uv-cache}"
export UV_PYTHON_DOWNLOADS=never
export UV_PYTHON=/usr/local/bin/python3

rm -rf out
mkdir -p out/bin out/lib
uv export --frozen --no-dev --no-emit-project --no-hashes -o /tmp/licence-verify-requirements.txt
uv pip install --python "$UV_PYTHON" --target out/lib --no-deps --link-mode copy \
    -r /tmp/licence-verify-requirements.txt
cp -R src/licence_verify out/lib/licence_verify
cat > out/lib/run.py <<'PY'
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from licence_verify.cli import main  # noqa: E402

main()
PY
cat > out/bin/licence-verify <<'SH'
#!/bin/sh
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 -I -B "$here/../lib/run.py" "$@"
SH
chmod +x out/bin/licence-verify
find out -name __pycache__ -prune -exec rm -rf {} +
