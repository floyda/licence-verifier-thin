#!/bin/sh
# Builds licence-verify into out/: the program, and cryptography with the dependencies requirements.lock names.
# Nothing outside out/ is needed at run time. Pip caches go to /tmp, never into the repository.
set -eu

rm -rf out
mkdir -p out/bin out/lib/licence_verify

PIP_CACHE_DIR=/tmp/licence-verify-pip-cache PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1 \
  python3 -m pip install --no-deps --require-hashes --only-binary=:all: --no-compile \
  --target out/lib -r requirements.lock

cp licence_verify/*.py out/lib/licence_verify/
# cffi installs a build helper there; the program does not use it.
rm -rf out/lib/bin

# -I keeps the current folder and the environment out of the import path, so only out/lib is searched.
cat > out/bin/licence-verify <<'LAUNCHER'
#!/bin/sh
lib=$(cd "$(dirname "$0")/../lib" && pwd) || exit 2
exec python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from licence_verify.cli import main; sys.exit(main(sys.argv[2:]))' "$lib" "$@"
LAUNCHER
chmod 755 out/bin/licence-verify
