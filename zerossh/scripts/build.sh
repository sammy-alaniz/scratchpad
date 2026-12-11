#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
mkdir -p dist
work=$(mktemp -d dist/.build.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
python3 -ISB scripts/build_helpers.py "$work"
output="$work/zerossh.py"
{
    cat "$work/header"
    while IFS= read -r module; do
        cat "$work/$module"
    done < "$work/order"
    cat <<'PYTHON'

if __name__ == "__main__":
    raise SystemExit(main())
PYTHON
} > "$output"
python3 -ISB scripts/build_helpers.py "$work" --verify
chmod 0644 "$output"
mv -fT -- "$output" dist/zerossh.py
