#!/usr/bin/env bash
# Run the full test suite locally before committing.
set -euo pipefail
cd "$(dirname "$0")"
echo "=== Running test suite ==="
python3 -m unittest discover -s tests -v
echo "=== All tests passed ==="
