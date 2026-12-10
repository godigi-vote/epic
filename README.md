# `epic.lks` — an identity provider, on a laptop

## Check what you cloned — added 2026-12-10, because a clone could not

**This repository's tag is signed, and until today a reader had no way to check it.** A fresh clone
answered `gpg: Can't check signature: No public key`, because the key was published in the sibling
repository and not in this one. **It is here now:**

    gpg --import signing-key.asc
    git verify-tag assignment-2026-12-10

**Fingerprint `287C B2BB E4C2 F9D1 D335  D118 F925 ABD2 C3C5 B781`**, Ed25519, `Kārlis Laganovskis
(godigi.vote release signing) <security@godigi.vote>`. **The same key signs `evote.lks`**, and the
full statement of what it signs, what it does not mean and how to check the published page lives
there: **`SIGNING.md` in [`godigi-vote/verifier`](https://github.com/godigi-vote/verifier)**. The key
file is duplicated here deliberately — **a public key does not drift, and a repository that needs a
second repository to be verifiable is not verifiable.**

**`assignment-2026-12-10` is not a release tag.** It names the commit this project's rights
assignment names, which is why its message says so.

**And the warning a stranger will see is correct**: `This key is not certified with a trusted
signature` means *you have not told gpg to trust this key*, which is what the fingerprint above is
for. A clone that verified without it would mean the reader had already trusted us.

## What this is published as, and what it is not open to — added 2026-12-09

**THIS REPOSITORY IS PUBLISHED.** Decided 2026-12-09, reversing `evote.lks` question 79's *"the
option is protected by NOT publishing"*: **this is the part that makes the staged run reproducible,
and seven published documents in `evote.lks` already describe it** — including that project's
`docs/THE-IDENTITY-APP.md`, which is about nothing else. **A reference a reader cannot follow is
worth less than the option that withholding it preserved.**

**AUTHORSHIP, stated here because publishing is what obliges it.** This project is **about 95%
AI-built** — the author's own estimate, not a measurement. **The measurable half travels with the
history**: every commit carries a `Co-Authored-By` trailer naming the model, and anybody who clones
this repository can count them. **The decisions, the corrections and the objections are the
author's.**

**CONTRIBUTIONS ARE NOT ACCEPTED.** Open to use, closed to contribution — `LICENSING.md`, decided
2026-12-05 and carried here with the terms. **The reason is not unfriendliness: an un-agreed
contribution means the copyright is no longer held by one party**, and only a holder of all of it can
offer terms other than Apache-2.0 later. Pull requests and issues are switched off rather than
ignored. **Staging, testing and integration are a different conversation, reachable by agreement.**

**AND THE CONSEQUENCE ACCEPTED BY PUBLISHING, in one line:** the Apache-2.0 grant on **this version**
cannot be retracted. **What it does not do is bind the copyright holder** — future versions may be
licensed differently by whoever holds all of the copyright, which is why an analogue under another
name is not needed to keep that freedom.

**A separate product since 2026-12-05**, when `evote.lks` question 77 was decided: an identity
provider is a different product with a different audience, and **one that lives inside the election
system it authenticates for is a conflation somebody will eventually object to.** It was built inside
that repository on 2026-12-04 and 12-05 and its history moved with it, so the two commits before that
date are the same commits.

**It is the application that identifies a person in our scope** — Karlis' own framing, and the one
sentence this product exists under. It stands in for **`eParaksts`**, Latvia's eIDAS-qualified
identity provider, for a staged student election whose electorate is synthetic.

**WHAT IT DOES, in two acts.** It **enrols** a code that is already on somebody else's roll, binding
a device key to it; and it then **authenticates** that code, returning a signed assertion a relying
party verifies under a key its operator was given out of band. [`FORMATS.md`](FORMATS.md) is the
normative statement of the bytes, and it is this product's and not a relying party's.

---

## THREE THINGS THAT ARE TRUE OF IT AND MUST STAY SAID

**A STAND-IN IDENTITY IS NOT AN IDENTITY.** Nothing here is eIDAS-qualified. Every claim resting on
it is scoped to the staged election, and no artefact it produces may be mistaken for one produced
with the real thing.

**THE DEVICE IS SIMULATED, AND SO IS THE HANDOVER.** In the real thing a device key is generated
inside StrongBox and **cannot leave the phone**; here it is a file under a key directory. And
question 76's one-time voucher is meant to pass from an organiser's hand to a person's — which
`./enrol.sh roll` does to itself, so a run of it demonstrates the code path and **not that anybody
handed anything to anybody**. **A harness that enrols a
thousand identities in a second is evidence about code and nothing else** — and the day a phone
performs an authentication is the day that sentence changes.

**AND A REPOSITORY BOUNDARY IS NOT A TRUST BOUNDARY.** Leaving `evote.lks` does **not** make this a
third party in that system's design: **one operator provisions both sides**, out of band, and that
system's threat model says *the identity provider in the student rollout is us*. The move buys the
ability to make the opposite claim **later**, when a different party runs one of them. It does not
make the claim now, and this paragraph exists so that nobody reads the directory layout as the
argument.

---

## What it does, and the order is the design

**THE ROLL IS FIRST.** The roll exists before anybody enrols; this enrols a code **already on it**;
and the relying party refuses one it does not hold. **So nothing here can create a voter**, and
enrolment authorises **authentication**, not eligibility. In the real system PMLP holds the roll and
`eParaksts` attests identity, and a person is on the roll whether or not they ever enrol.

```sh
./check.sh                                        # the one command: compile and check
./enrol.sh keys out/keys                          # BOTH keys, once
./enrol.sh key  out/keys assertion                # a public half, to PROVISION
./enrol.sh vouchers out/keys handout.txt <ROLL.TSV> 20   # mint N, ONCE
./enrol.sh one  out/keys <ELECTION> <CODE> <VOUCHER>     # enrol one identity
./enrol.sh roll out/keys <ELECTION> <ROLL.TSV> 20 # enrol the first N eligible
./enrol.sh deliver <REGISTER> out/records/<CODE>.txt
./enrol.sh auth out/keys <ELECTION> <CODE> <CHALLENGE>   # AUTHENTICATE one
./enrol.sh login <IDENTITY> out/keys <ELECTION> <CODE>   # the whole leg
```

**TWO KEYS AND TWO RECIPIENTS**, created together and provisioned apart: `enrolment` goes to the
roll's holder and says *this code has enrolled a device*, once; `assertion` goes to the identity role
and says *this code authenticated*, per session. The domain tags already stop either artefact being
accepted by the wrong recipient — **the reason for two keys is the other direction**: retiring the
enrolment authority must not silently invalidate every authentication.

| file | what it is |
|---|---|
| `src/.../EnrolmentRecord.java` | the `0x50` format — 74 fixed big-endian signed bytes, rendered as text with the clear code beside the hash that was signed |
| `src/.../CheckEnrolment.java` | **what the roll's holder forks.** Exit 0 accepted, 1 refused, and *unreadable* is its own verdict |
| `src/.../Enrol.java` | **redeems the organiser's one-time voucher**, binds a device key to one code, records the binding **here and nowhere else**, and signs the mark |
| `src/.../Vouchers.java` | the one-time codes: minted from `SecureRandom`, **bound to one roll code**, stored as `H(code \| secret)` so none can be printed twice |
| `src/.../IssueVouchers.java` | mints a batch and writes the handout sheet **once**, 0600, with the warning on the sheet itself |
| `src/.../AuthAssertion.java` | the `0x51` format — **106 signed bytes at version 2**, with a 32-byte **challenge the relying party minted** and `asserted_at` in milliseconds |
| `src/.../DeviceProof.java` | the `0x52` format — the device's proof of possession **over that same challenge**, and **it never leaves this product** |
| `src/.../Authenticate.java` | the authenticator: the device signs, this verifies that **against the binding `devices.tsv` recorded**, and only then signs the assertion |
| `src/.../CheckAssertion.java` | **what the identity role forks**, for the same reason the roll's holder forks the other one. Four checks, and **freshness is one of them** |
| `src/.../Devices.java` | the recorded bindings, read back — and **a code recorded twice is a refusal**, because nothing here can tell which device the person holds |
| `src/.../Keys.java` | the two authority keys, each **refused a replacement** on its own |
| `test/.../EnrolmentRecordTest.java` | **18 checks** — the layout, the round trip, and six refusals |
| `test/.../AuthAssertionTest.java` | **36 checks** — the layout, the round trip to the millisecond, the challenge compared and edited, freshness on both sides, and a device that is not the enrolled one |
| `test/.../VouchersTest.java` | **20 checks** — the alphabet, normalisation, the binding, and every refusal: no voucher, another person's, mistyped, already redeemed, and a store with two for one code |

## IT DEPENDS ON NOTHING, and that is a property rather than a boast

`src/` compiles with **a JDK and nothing else**, and this repository declares no dependency of any
kind. That is what lets a relying party **fork** a verifier with `java -cp out/classes` and take
nothing else onto a classpath — which is how both relying parties use it, because the tier that
moves those bytes is forbidden to judge them.

**It also means the integration is a PATH and not a build.** A relying party is configured with
where these classes live and with a public key; there is no artefact to publish, no version to
resolve, and nothing to vendor.

## WHY THE ASSERTION IS THE PROVIDER'S WORD AND NOT THE DEVICE'S

**A relying party must not verify a device signature.** In the real system `eParaksts` authenticates
the person and the relying party verifies **the provider's** assertion, so this keeps that division
exactly — the phone proves possession here, this vouches onward, and **the device's proof is
discarded where it was checked.**

Three things fall out of it, and each is a property rather than a convenience: **nobody downstream
holds a device key**, so a relying party cannot recognise a device; **nobody re-implements identity
assurance**, because what they check is one signature from one provisioned key, today and after
`eParaksts` replaces this; and **what is weak is weak in one place.**

**AND THE DEVICE PROOF IS VERIFIED AGAINST `devices.tsv`, NOT AGAINST THE KEY THAT SIGNED IT.** A
program verifying its own signature agrees with itself; verifying against the **recorded** public
half is what makes the enrolment load-bearing, so a device key that is not the enrolled one is
refused rather than believed.

## The three things the enrolment format refuses, and why each one is in the test

1. **AN EDITED CLEAR CODE.** The signature covers `code_hash`, so a file whose clear `code` was
   changed would verify under the key that signed it **while telling the roll's holder to mark
   somebody else.** `parse` refuses it rather than trusting the signature.
2. **ANOTHER ELECTION'S RECORD.** It verifies on its own and names its own election, so a recipient
   must **compare** rather than trust — which is why the election hash is an argument to the verifier
   and not read out of the record.
3. **A SECOND ENROLMENT OF ONE CODE**, refused here *and* by the roll's holder. Two refusals for one
   mistake, which is what to do wherever a mistake is irreversible.

## What is NOT here

- **The Android application.** This is the same party's side driven from a terminal, so the chain can
  be built and rehearsed before any phone exists. The app is what a student will hold.
- **Any check against a roll.** Asking would make this a second reader of it. The roll's holder is
  the one party that answers *may this person vote*, and it refuses what it does not hold.
- **Revocation.** A lost or replaced device leaves a row that still says *eligible*, and there is
  nothing here that may take an identity off a device. The relying party's own withdrawal mechanism
  is the real system's answer; this product's is undecided.
- ~~**One-time enrolment codes.**~~ **BUILT 2026-12-05** — [`FORMATS.md`](FORMATS.md) §7. An
  organiser mints a sheet with `./enrol.sh vouchers`, hands each code to that person **in person**,
  and the device redeems it. **A SECOND ENROLMENT OF ONE CODE IS NOW REFUSED THREE TIMES**, in three
  parties' hands: the voucher is spent, the device key file exists, and the relying party's own
  `UPDATE ... WHERE enrolled_on IS NULL` changes no row.

  **AND THE HANDOVER IS SIMULATED IN THE HARNESS**, which is the second sentence this product has to
  carry beside *the device is simulated*: `./enrol.sh roll` mints and redeems in one breath, so
  **nobody hands anything to anybody** and what it shows is the code path. The real procedure is two
  commands and two people.
- ~~**Single-use assertions.**~~ **BUILT 2026-12-05** — `auth_assertion 2` carries a 32-byte
  challenge the relying party minted, and the device signs over it too, so this product cannot answer
  a nonce the device never saw. **The half that is not here is the memory**: minting, spending and
  expiring are the relying party's, and [`FORMATS.md`](FORMATS.md) §3 says what it owes.

## The one relying party that exists

**`evote.lks`**, at `../evote.lks` — a prototype of a public election system. Its
`docs/THE-ENROLMENT-SYNC.md` holds **the flow**: that the register is first, that a code off the roll
is refused `404`, that enrolment closes when issuance opens, and which of its roles verifies what.
**This repository holds the formats** ([`FORMATS.md`](FORMATS.md)), and neither restates the other.
