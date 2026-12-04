#!/bin/sh
# THE ONE COMMAND for this repository: compile with a JDK and run both formats'
# checks. A separate product since 2026-12-05 (evote.lks question 77), so it has
# its own entry point rather than being a step in somebody else's sweep -- which
# is what it was, and which is how it came to be in NO sweep at all for a day.
#
# It takes no arguments, needs no database, no cluster, no network and no
# provisioning: THIS REPOSITORY DEPENDS ON NOTHING, and that is the property
# that lets a relying party fork its verifier with `java -cp out/classes`.
set -e
cd "$(dirname "$0")"
./build.sh
echo
echo "the formats are FORMATS.md's, normatively, and a relying party implements"
echo "against that file rather than against this output."
