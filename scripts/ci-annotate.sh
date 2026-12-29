#!/usr/bin/env bash
# Prints the failing lines of a "go test" log as GitHub error annotations, so they can be read on the run's summary page
# without downloading the log. Usage: bash scripts/ci-annotate.sh test.log
grep -E -A3 '(--- FAIL|_test\.go:[0-9]+:|^FAIL|^panic:|\.go:[0-9]+:[0-9]+:)' "$1" | head -300 | awk '
  { line = $0; gsub(/%/, "%25", line); gsub(/\r/, "", line)
    if (length(buf) + length(line) > 3000 && buf != "") { if (n < 9) { n++; print "::error title=Test output " n "::" buf } buf = "" }
    buf = buf line "%0A" }
  END { if (buf != "" && n < 9) { n++; print "::error title=Test output " n "::" buf } }'
