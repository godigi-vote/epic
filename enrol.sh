#!/bin/sh
# `epic.lks` ON A LAPTOP: the identity provider's enrolment side, as a harness.
# docs/THE-ENROLMENT-SYNC.md, built 2026-12-04.
#
#   ./enrol.sh keys KEYDIR                      # the enrolment authority's key
#   ./enrol.sh key  KEYDIR                      # print its PUBLIC half
#   ./enrol.sh one  KEYDIR ELECTION CODE [OUT]  # enrol one identity
#   ./enrol.sh roll KEYDIR ELECTION ROLL.TSV N  # enrol the first N eligible
#   ./enrol.sh deliver REGISTER RECORD          # hand a record to the register
#
#     KEYDIR    where the authority key and the per-device keys live
#     ELECTION  the sealed manifest_hash -- roles/manifest /manifest/hash
#     ROLL.TSV  campus/out/roll.tsv, or any file in its grammar
#     REGISTER  roles/register/standin's base URL
#
# WHAT THIS IS AND IS NOT. `epic.lks` IS OUR SUBSTITUTE FOR eParaksts, and it
# IDENTIFIES A PERSON IN OUR SCOPE -- question 76, 2026-12-04. The Android
# application is what a student will hold; THIS is the same party's enrolment
# side driven from a terminal, so that the rest of the chain can be built and
# rehearsed before any phone exists.
#
# THE DEVICE IS SIMULATED, AND THAT IS THE ONE SENTENCE TO CARRY. In the real
# thing a device key is generated inside StrongBox and cannot leave the phone;
# here it is a file in KEYDIR/devices/. A harness that enrols a thousand
# identities in a second is evidence about code and nothing else -- the same
# discipline question 13 applies to synthetic data, applied to a person.
#
# AND A STAND-IN IDENTITY IS NOT AN IDENTITY: nothing here is eIDAS-qualified,
# so every claim resting on it is scoped to the staged election.
#
# WHAT IT COMPUTES: NOTHING. Question 43 -- a shell may not hash or sign.
# lks.evote.epic.Enrol holds the key and signs; lks.evote.epic.CheckEnrolment is
# what says whether a finished record is acceptable; the register verifies it
# again before it marks anything. Every line here is curl, text and a
# comparison.
set -e
cd "$(dirname "$0")"

CLASSES=out/classes
mode=${1:-}
[ -n "$mode" ] || { sed -n '2,10p' "$0"; exit 2; }

mkdir -p "$CLASSES"
javac -Xlint:all -d "$CLASSES" $(find src -name '*.java')

case "$mode" in
keys)
    KEYDIR=${2:-}
    [ -n "$KEYDIR" ] || { echo "usage: $0 keys KEYDIR" >&2; exit 2; }
    if [ -f "$KEYDIR/enrolment.key" ]; then
        echo "an enrolment authority key is already at $KEYDIR/enrolment.key (not replaced)"
        echo "  a second key is a second identity provider: retire this one deliberately."
        exit 0
    fi
    mkdir -p "$KEYDIR"
    chmod 700 "$KEYDIR"
    java -cp "$CLASSES" lks.evote.epic.Keys "$KEYDIR"
    echo
    echo "PROVISION THE PUBLIC HALF INTO roles/register/standin as ENROLMENT_KEY."
    echo "Until it is there, that register accepts no enrolments at all -- which is an"
    echo "operator declaring exactly that, not a fault (THE-ENROLMENT-SYNC.md section 8)."
    exit 0
    ;;
key)
    KEYDIR=${2:-}
    [ -n "$KEYDIR" ] || { echo "usage: $0 key KEYDIR" >&2; exit 2; }
    exec cat "$KEYDIR/enrolment.pub"
    ;;
one)
    KEYDIR=${2:-}
    ELECTION=${3:-}
    CODE=${4:-}
    OUT=${5:-out/enrolment-$CODE.txt}
    [ -n "$KEYDIR" ] && [ -n "$ELECTION" ] && [ -n "$CODE" ] || {
        echo "usage: $0 one KEYDIR ELECTION CODE [OUT]" >&2; exit 2; }
    mkdir -p out
    exec java -cp "$CLASSES" lks.evote.epic.Enrol "$KEYDIR" "$ELECTION" "$CODE" "$OUT"
    ;;
roll)
    KEYDIR=${2:-}
    ELECTION=${3:-}
    ROLL=${4:-}
    N=${5:-10}
    [ -n "$KEYDIR" ] && [ -n "$ELECTION" ] && [ -s "$ROLL" ] || {
        echo "usage: $0 roll KEYDIR ELECTION ROLL.TSV [N]" >&2; exit 2; }
    mkdir -p out/records
    # THE ROLL IS READ AND NEVER WRITTEN. epic.lks is not a second holder of it:
    # it takes codes that are already there, which is the whole of section 2's
    # flow -- the register is first. A code this misses is a person who cannot
    # authenticate; a code the register does not hold is refused by the
    # register, not by this loop.
    enrolled=0
    awk -F'\t' '$1 == "V" && $5 == "yes" { print $3 }' "$ROLL" | head -n "$N" | while read -r code; do
        java -cp "$CLASSES" lks.evote.epic.Enrol "$KEYDIR" "$ELECTION" "$code" \
            "out/records/$code.txt" > /dev/null
        echo "  enrolled $code"
    done
    echo "records are in out/records/ -- deliver each one with: $0 deliver REGISTER FILE"
    echo "NOTHING IS A MARK YET: the register sets enrolled_on only for a code on its roll."
    exit 0
    ;;
deliver)
    REGISTER=${2:-}
    RECORD=${3:-}
    [ -n "$REGISTER" ] && [ -s "$RECORD" ] || {
        echo "usage: $0 deliver REGISTER RECORD" >&2; exit 2; }
    # The envelope roles/log /close and roles/manifest /supersede both take, so
    # that an operator who has delivered one has delivered all three. The record
    # travels AS TEXT: every signature over it is over those bytes.
    python3 -c 'import json,sys;print(json.dumps({"record":open(sys.argv[1]).read()}))' \
        "$RECORD" > out/deliver.json
    code=$(curl -s -o out/delivered.json -w '%{http_code}' \
        -H 'Content-Type: application/json' --data-binary @out/deliver.json \
        "$REGISTER/enrolment") || { echo "the register did not answer" >&2; exit 1; }
    echo "$REGISTER/enrolment answered $code"
    cat out/delivered.json
    echo
    case "$code" in
    200) echo "MARKED: that code is on the roll and has now enrolled a device." ;;
    404) echo "NOT ON THE ROLL, and nothing was written. THE REGISTER IS FIRST: this"
         echo "record cannot create a voter, which is the property section 2 is about." ;;
    409) echo "ALREADY ENROLLED: the mark is set and this is not a second one." ;;
    *)   echo "REFUSED, and nothing was written. The reason above is the register's own."
         exit 1 ;;
    esac
    exit 0
    ;;
*)
    sed -n '2,10p' "$0"
    exit 2
    ;;
esac
