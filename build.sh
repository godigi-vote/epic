#!/bin/sh
# Compile `epic.lks`'s enrolment side and run the format's own checks.
#
# ONE CLOSURE, NO DEPENDENCIES: src/ compiles with a JDK and nothing else, which
# tools/isolation.py asserts of every source root in this repository. The
# register FORKS lks.evote.epic.CheckEnrolment rather than linking it, so
# nothing here is on any service's classpath by accident.
#
# WHAT IS NOT HERE: the Android application. This is the same party's enrolment
# side on a laptop, so the chain can be built before a phone exists -- and
# THE DEVICE IS SIMULATED, which README.md says where a reader meets it.
set -e
cd "$(dirname "$0")"
CLASSES=out/classes
mkdir -p "$CLASSES"
javac -Xlint:all -d "$CLASSES" $(find src test -name '*.java')
echo "compiled with a JDK and nothing else"
java -cp "$CLASSES" lks.evote.epic.EnrolmentRecordTest
java -cp "$CLASSES" lks.evote.epic.AuthAssertionTest
java -cp "$CLASSES" lks.evote.epic.VouchersTest
