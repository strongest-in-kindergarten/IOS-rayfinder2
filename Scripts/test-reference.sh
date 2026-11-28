#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/classes" "$WORK/test/fixtures"
cp "$ROOT"/Tests/RayCoreTests/Fixtures/{blocklist,iran}.txt "$WORK/test/fixtures/"
javac -encoding UTF-8 -d "$WORK/classes" "$ROOT"/Reference/*.java
(cd "$WORK" && java -Dfile.encoding=UTF-8 -cp classes com.rayfinder.java.CoreTest)
