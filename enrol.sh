#!/bin/sh
# `epic.lks` ON A LAPTOP: the identity provider's enrolment side, as a harness.
# FORMATS.md. Built 2026-12-04, and a separate product since 2026-12-05.
#
#   ./enrol.sh keys KEYDIR                      # BOTH keys: enrolment, assertion
#   ./enrol.sh key  KEYDIR [enrolment|assertion]  # print a PUBLIC half
#   ./enrol.sh vouchers KEYDIR HANDOUT.txt ROLL.TSV N   # mint N, ONCE
#   ./enrol.sh one  KEYDIR ELECTION CODE VOUCHER [OUT]   # enrol one identity
#   ./enrol.sh roll KEYDIR ELECTION ROLL.TSV N  # enrol the first N eligible
#   ./enrol.sh deliver REGISTER RECORD          # hand a record to the register
#   ./enrol.sh auth KEYDIR ELECTION CODE CHALLENGE [OUT]   # AUTHENTICATE one
#   ./enrol.sh login IDENTITY KEYDIR ELECTION CODE  # drive the whole leg
#
#     KEYDIR    where the two authority keys and the per-device keys live
#     ELECTION  the sealed manifest_hash -- roles/manifest /manifest/hash
#     ROLL.TSV  campus/out/roll.tsv, or any file in its grammar
#     REGISTER  roles/register/standin's base URL
#     VOUCHER   the one-time code an organiser handed to that person IN PERSON.
#               Bound to THAT code and single-use -- evote.lks question 76
#     IDENTITY  the relying party's identity tier -- its /challenge is fetched
#     CHALLENGE 32 bytes of hex the RELYING PARTY minted. NOT OURS TO INVENT:
#               a nonce the asserting party chose for itself proves nothing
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
[ -n "$mode" ] || { sed -n "2,16p" "$0"; exit 2; }

mkdir -p "$CLASSES"
javac -Xlint:all -d "$CLASSES" $(find src -name '*.java')

case "$mode" in
keys)
    KEYDIR=${2:-}
    [ -n "$KEYDIR" ] || { echo "usage: $0 keys KEYDIR" >&2; exit 2; }
    mkdir -p "$KEYDIR"
    chmod 700 "$KEYDIR"
    # IT NO LONGER BAILS WHEN ONE KEY EXISTS, and that is 2026-12-05's change
    # rather than a loosening: there are TWO keys now, and an installation that
    # already had an enrolment key would otherwise have been unable to acquire
    # an assertion key without deleting the key every delivered record verifies
    # under. Keys refuses to replace EACH half on its own, which is where that
    # refusal belongs -- a shell may not decide it (question 43's neighbour: a
    # shell that decided this would be a second implementation of the rule).
    java -cp "$CLASSES" lks.evote.epic.Keys "$KEYDIR"
    echo
    echo "PROVISION THE TWO PUBLIC HALVES INTO TWO SERVICES, out of band:"
    echo "  enrolment -> roles/register/standin, as ENROLMENT_KEY"
    echo "  assertion -> roles/identity,         as PROVIDER_KEY"
    echo "Until each is there, that service accepts nothing of the kind -- which is an"
    echo "operator declaring exactly that, not a fault (THE-ENROLMENT-SYNC.md section 8)."
    exit 0
    ;;
key)
    KEYDIR=${2:-}
    WHICH=${3:-enrolment}
    [ -n "$KEYDIR" ] || { echo "usage: $0 key KEYDIR [enrolment|assertion]" >&2; exit 2; }
    case "$WHICH" in
    enrolment|assertion) ;;
    *) echo "there are two keys and they go to two services: enrolment|assertion" >&2
       exit 2 ;;
    esac
    [ -f "$KEYDIR/$WHICH.pub" ] || {
        echo "no $WHICH key at $KEYDIR/$WHICH.pub -- run: $0 keys $KEYDIR" >&2; exit 1; }
    exec cat "$KEYDIR/$WHICH.pub"
    ;;
vouchers)
    KEYDIR=${2:-}
    HANDOUT=${3:-}
    ROLL=${4:-}
    N=${5:-10}
    [ -n "$KEYDIR" ] && [ -n "$HANDOUT" ] && [ -s "$ROLL" ] || {
        echo "usage: $0 vouchers KEYDIR HANDOUT.txt ROLL.TSV [N]" >&2; exit 2; }
    mkdir -p "$(dirname "$HANDOUT")"
    exec java -cp "$CLASSES" lks.evote.epic.IssueVouchers "$KEYDIR" "$HANDOUT" \
        --roll "$ROLL" "$N"
    ;;
one)
    KEYDIR=${2:-}
    ELECTION=${3:-}
    CODE=${4:-}
    VOUCHER=${5:-}
    OUT=${6:-out/enrolment-$CODE.txt}
    [ -n "$KEYDIR" ] && [ -n "$ELECTION" ] && [ -n "$CODE" ] && [ -n "$VOUCHER" ] || {
        echo "usage: $0 one KEYDIR ELECTION CODE VOUCHER [OUT]" >&2
        echo "  the VOUCHER is what an organiser handed that person in person -- mint" >&2
        echo "  them with: $0 vouchers KEYDIR HANDOUT.txt ROLL.TSV N" >&2
        exit 2; }
    mkdir -p out
    exec java -cp "$CLASSES" lks.evote.epic.Enrol "$KEYDIR" "$ELECTION" "$CODE" "$VOUCHER" \
        "$OUT"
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
    #
    # ====================================================================
    # THE HANDOVER IS SIMULATED HERE, AND THAT IS THE SECOND SENTENCE THIS
    # HARNESS HAS TO CARRY
    # ====================================================================
    #
    # Question 76 put a one-time code in an ORGANISER's hand and a PERSON's,
    # and this loop holds both halves: it mints a voucher and redeems it in the
    # same breath, so NOBODY HANDED ANYTHING TO ANYBODY. What that
    # demonstrates is the code path and not a handover -- exactly as THE DEVICE
    # IS SIMULATED covers the key, and for the same reason: a harness that
    # enrols a thousand identities in a second is evidence about code and
    # nothing else.
    #
    # THE REAL PROCEDURE IS TWO COMMANDS AND TWO PEOPLE: an organiser runs
    # `vouchers` once and hands the sheet out in person; each student's device
    # runs `one` with their own voucher. That is what `vouchers` exists for, and
    # it is why this loop is not the thing to copy into a rollout.
    echo "THE HANDOVER IS SIMULATED: this mints and redeems in one breath, so it shows the"
    echo "code path and NOT that anybody handed anything to anybody (question 76)."
    java -cp "$CLASSES" lks.evote.epic.IssueVouchers "$KEYDIR" out/handout-harness.txt \
        --roll "$ROLL" "$N" | sed 's/^/  /'
    awk -F'\t' '$1 !~ /^#/ && NF == 2 { print $1, $2 }' out/handout-harness.txt \
        | while read -r code voucher; do
        [ -f "out/records/$code.txt" ] && continue
        java -cp "$CLASSES" lks.evote.epic.Enrol "$KEYDIR" "$ELECTION" "$code" "$voucher" \
            "out/records/$code.txt" > /dev/null
        echo "  enrolled $code"
    done
    rm -f out/handout-harness.txt
    echo "the harness's handout sheet is DELETED -- it was a list of bearer secrets, and the"
    echo "store beside it keeps only hashes, so none of them can be printed again."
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
auth)
    KEYDIR=${2:-}
    ELECTION=${3:-}
    CODE=${4:-}
    CHALLENGE=${5:-}
    OUT=${6:-out/assertion-$CODE.txt}
    [ -n "$KEYDIR" ] && [ -n "$ELECTION" ] && [ -n "$CODE" ] && [ -n "$CHALLENGE" ] || {
        echo "usage: $0 auth KEYDIR ELECTION CODE CHALLENGE [OUT]" >&2
        echo "  the CHALLENGE comes from the relying party's GET /challenge and is" >&2
        echo "  SINGLE-USE there -- version 2, evote.lks question 78" >&2
        exit 2; }
    mkdir -p out
    # AUTHENTICATION IS NOT ENROLMENT, and this verb refuses a code that has not
    # enrolled: enrolment authorises authentication (question 76), so the order
    # is the design and not a convenience. The device's own proof of possession
    # is made and checked inside that program and NEVER WRITTEN HERE -- section
    # 9's architectural point is that a relying party must not hold a citizen's
    # key.
    exec java -cp "$CLASSES" lks.evote.epic.Authenticate "$KEYDIR" "$ELECTION" "$CODE" \
        "$CHALLENGE" "$OUT"
    ;;
login)
    IDENTITY=${2:-}
    KEYDIR=${3:-}
    ELECTION=${4:-}
    CODE=${5:-}
    [ -n "$IDENTITY" ] && [ -n "$KEYDIR" ] && [ -n "$ELECTION" ] && [ -n "$CODE" ] || {
        echo "usage: $0 login IDENTITY KEYDIR ELECTION CODE" >&2; exit 2; }
    mkdir -p out
    # THE WHOLE AUTHENTICATION LEG IN ONE COMMAND, AND IT IS THREE ROUND TRIPS
    # SINCE VERSION 2 -- evote.lks question 78. It is what a phone will do:
    #
    #   1. FETCH A CHALLENGE from the relying party. It minted it, it remembers
    #      it, and it will SPEND it -- which is the half that makes an assertion
    #      single-use rather than merely fresh.
    #   2. AUTHENTICATE to the provider over that challenge. The device signs
    #      it and so does the provider, so nothing here can answer a nonce the
    #      device never saw.
    #   3. PRESENT the assertion WITH the challenge it answers. The relying
    #      party passes both to the forked verifier, which COMPARES them -- so a
    #      client that names a different challenge is refused by a signature
    #      rather than believed.
    #
    # THE PROVIDER'S STORE ANSWERS THE AGE AND THE DEVICE DOES NOT: a device
    # that could assert an age could assert the wrong one.
    CHALLENGE=$(curl -sf "$IDENTITY/challenge" \
        | sed 's/.*"challenge":"\([0-9A-Fa-f]*\)".*/\1/')
    [ -n "$CHALLENGE" ] || { echo "$IDENTITY/challenge issued nothing -- is that instance" >&2
        echo "  configured for a device-bound provider? An instance that authenticates on a" >&2
        echo "  bare code issues no challenge and says so (403)." >&2; exit 1; }
    echo "  challenge     $CHALLENGE  -- minted by $IDENTITY, single-use there"
    java -cp "$CLASSES" lks.evote.epic.Authenticate "$KEYDIR" "$ELECTION" "$CODE" \
        "$CHALLENGE" "out/assertion-$CODE.txt" | sed 's/^/  /'
    python3 -c 'import json,sys;print(json.dumps({"assertion":open(sys.argv[1]).read(),
        "challenge":sys.argv[2]}))' "out/assertion-$CODE.txt" "$CHALLENGE" > out/login.json
    code=$(curl -s -o out/login-answer.json -w '%{http_code}' \
        -H 'Content-Type: application/json' --data-binary @out/login.json \
        "$IDENTITY/authenticate") || { echo "person_id did not answer" >&2; exit 1; }
    echo "$IDENTITY/authenticate answered $code"
    cat out/login-answer.json
    echo
    case "$code" in
    200) echo "AUTHENTICATED, and the age is the PROVIDER'S STORE's answer. It says nothing"
         echo "about entitlement: the register's roll answers that (decision 11 keeps the"
         echo "two facts in two hands)."
         echo "AND THAT CHALLENGE IS NOW SPENT: presenting this file again is refused, which"
         echo "is what version 2 bought and is worth seeing for yourself." ;;
    403) echo "REFUSED: that instance is not configured for this provider, and it will not"
         echo "guess (THE-ENROLMENT-SYNC.md section 8)." ;;
    *)   echo "REFUSED, and the reason above is person_id's own."
         exit 1 ;;
    esac
    exit 0
    ;;
*)
    sed -n '2,22p' "$0"
    exit 2
    ;;
esac
