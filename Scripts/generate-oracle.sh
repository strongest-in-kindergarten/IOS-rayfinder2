#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
javac -encoding UTF-8 -d "$WORK" "$ROOT"/Reference/*.java "$ROOT/Tools/Oracle.java"
java -Dfile.encoding=UTF-8 -cp "$WORK" com.rayfinder.java.Oracle "$ROOT/Tests/RayCoreTests/Fixtures/iran.txt" > "$ROOT/Tests/RayCoreTests/Fixtures/android-oracle.json"
