#!/bin/sh
# Builds the verifier into out/: the program, its launcher and its pinned dependencies.
set -eu
cd "$(dirname "$0")"
rm -rf out
mkdir -p out/bin out/app out/lib
export PIP_CACHE_DIR=/tmp/pip-cache
python3 -m pip install --no-deps --only-binary=:all: --target out/lib -r requirements.lock
cp src/licence_verify.py out/app/licence_verify.py
cat > out/bin/licence-verify <<'LAUNCH'
#!/bin/sh
d=$(cd "$(dirname "$0")/.." && pwd)
exec python3 -S -E "$d/app/licence_verify.py" "$@"
LAUNCH
chmod 755 out/bin/licence-verify
find out -name __pycache__ -type d -prune -exec rm -rf {} +
