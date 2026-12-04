# `epic/` — the identity provider, on a laptop: enrolment and authentication

**Built 2026-12-04, and the authentication side on 2026-12-05.** `epic.lks` is **our substitute for
`eParaksts`**, and Karlis' own framing is the one sentence this component exists under: **it is the
application that identifies a person in our scope.** The Android application is what a student will
hold; **this is the same party driven from a terminal**, so the rest of the chain can be built and
rehearsed before any phone exists.

**AND IT IS WHAT REPLACED KNOWING THE CODE.** Until 2026-12-05 `roles/identity` authenticated
anybody who could name an identity code, and the roll is a file — so the whole electorate's
credentials were a TSV. An assertion cannot be produced without the device key this component bound
to that code at enrolment.

**THE DEVICE IS SIMULATED.** In the real thing a device key is generated inside StrongBox and
**cannot leave the phone** ([`../docs/THE-IDENTITY-APP.md`](../docs/THE-IDENTITY-APP.md) §1); here it
is a file under `out/keys/devices/`. **A harness that enrols a thousand identities in a second is
evidence about code and nothing else** — question 13's discipline for synthetic data, applied to a
person.

**AND A STAND-IN IDENTITY IS NOT AN IDENTITY.** Nothing here is eIDAS-qualified, so every claim
resting on it is scoped to the staged election. In
[`../docs/THE-DATA.md`](../docs/THE-DATA.md) §4's phasing this is **phase 2 — real students,
synthetic identity, no identity codes processed** — which is why it changes nothing a DPO was told:
the codes it binds are `campus/`'s own, every one beginning `99`, **which no day of a month can be**.

---

## What it does, and the order is the design

**THE REGISTER IS FIRST** ([`../docs/THE-ENROLMENT-SYNC.md`](../docs/THE-ENROLMENT-SYNC.md) §2). The
roll exists before anybody enrols; this enrols a code **already on it**; and the register refuses one
it does not hold. **So nothing here can create a voter**, and enrolment authorises
**authentication**, not eligibility.

```sh
./build.sh                                        # compile and run both formats' checks
./enrol.sh keys out/keys                          # BOTH keys, once
./enrol.sh key  out/keys assertion                # a public half, to PROVISION
./enrol.sh one  out/keys <ELECTION> <CODE>        # enrol one identity
./enrol.sh roll out/keys <ELECTION> ../campus/out/roll.tsv 20
./enrol.sh deliver <REGISTER> out/records/<CODE>.txt
./enrol.sh auth out/keys <ELECTION> <CODE>        # AUTHENTICATE an enrolled code
./enrol.sh login <IDENTITY> out/keys <ELECTION> <CODE>   # the whole leg
```

**TWO KEYS AND TWO RECIPIENTS**, created together and provisioned apart:
`enrolment` goes to `roles/register/standin` as `ENROLMENT_KEY` and says *this code has enrolled a
device*, once; `assertion` goes to `roles/identity` as `PROVIDER_KEY` and says *this code
authenticated*, per session. The domain tags already differ, so one key could not produce an
artefact the wrong recipient accepted — **the reason for two is the other direction**: retiring the
enrolment authority must not silently invalidate every authentication, and an operator who rotates
one must not discover the coupling when a student cannot log in.

| file | what it is |
|---|---|
| `src/.../EnrolmentRecord.java` | the format: **74 fixed big-endian signed bytes** — `0x50`, version, the election, **`code_hash`**, and the day — rendered as text with the clear code beside the hash that was signed |
| `src/.../CheckEnrolment.java` | **what the register forks**, because that tier performs no cryptography (question 43). Exit 0 accepted, 1 refused, and *unreadable* is its own verdict |
| `src/.../Enrol.java` | binds a device key to one code, records the binding **here and nowhere else**, and signs the mark |
| `src/.../AuthAssertion.java` | the assertion: **82 signed bytes** — `0x51`, version, the election, `code_hash`, and **`asserted_at` in milliseconds**, because an assertion's whole value is freshness |
| `src/.../DeviceProof.java` | `0x52`, the device's proof of possession — **and it never leaves this component** |
| `src/.../Authenticate.java` | the authenticator: the device signs, this verifies that signature **against the binding `devices.tsv` recorded**, and only then signs the assertion |
| `src/.../CheckAssertion.java` | **what `roles/identity` forks**, for the same reason the register forks the other one. Four checks, and **freshness is one of them** |
| `src/.../Devices.java` | the recorded bindings, read back — and **a code recorded twice is a refusal**, because nothing here can tell which device the person holds |
| `src/.../Keys.java` | the two authority keys, each **refused a replacement** on its own |
| `test/.../EnrolmentRecordTest.java` | **18 checks, 0 failures** — the layout, the round trip, and six refusals |
| `test/.../AuthAssertionTest.java` | **27 checks, 0 failures** — the layout, the round trip to the millisecond, freshness on both sides, and a device that is not the enrolled one |

## WHY THE ASSERTION IS THE PROVIDER'S WORD AND NOT THE DEVICE'S

[`../docs/THE-ENROLMENT-SYNC.md`](../docs/THE-ENROLMENT-SYNC.md) §9's architectural point, and it
decides the whole shape: **`roles/identity` must not verify a device signature.** In the real system
`eParaksts` authenticates the person and our side verifies **the provider's** assertion, so the
stand-in keeps that division exactly — the phone proves possession here, this vouches to the relying
party, and **the device's proof is discarded where it was checked.**

Three things fall out of it, and each is a property rather than a convenience: **nobody downstream
holds a device key**, so §4's rule survives; **we re-implement no identity assurance**, because what
the relying party checks is one signature from one provisioned key, today and after `eParaksts`
replaces this; and **what is weak is weak in one place**, which is what lets *a stand-in identity is
not an identity* attach to a single component.

**AND THE DEVICE PROOF IS VERIFIED AGAINST `devices.tsv` AND NOT AGAINST THE KEY THAT SIGNED IT.**
A program verifying its own signature agrees with itself; verifying against the **recorded** public
half is what makes the enrolment load-bearing, so a device key that is not the enrolled one is
refused rather than believed.

**WHAT NOBODY CHECKS: whether an assertion has been presented before.** There is no nonce in the
format and no spent set anywhere, because the memory that would hold one is the retention decision
11 forbids `roles/identity`. **Question 78**, and the version byte is how a single-use assertion
arrives if it is settled the other way.

## The three things the ENROLMENT format refuses, and why each one is in the test

1. **AN EDITED CLEAR CODE.** The signature covers `code_hash`, so a file whose clear `code` was
   changed would verify under the key that signed it **while telling the register to mark somebody
   else.** `parse` refuses it rather than trusting the signature: *the clear identifier and the
   signed one are different people.*
2. **ANOTHER ELECTION'S RECORD.** It verifies on its own and names its own election, so a recipient
   must **compare** rather than trust — which is why the election hash is an argument to
   `CheckEnrolment` and not read out of the record.
3. **A SECOND ENROLMENT OF ONE CODE**, refused here *and* by the register. Two refusals for one
   mistake, which is what this project does wherever a mistake is irreversible — and revocation is
   **not built** (§6), so there is nothing here that may take an identity off a device.

## What is NOT here

- **The Android application.** Question 60 parked the Android *voting* client and that stands; what
  revives is the identity app, and **question 77 is where its code finally lives** — a sibling
  repository when it authenticates a real person, this tree while it exists to unblock the web
  client's authentication leg.
- ~~**The assertion that authenticates a voter**~~ — **BUILT 2026-12-05**, and it is the piece that
  replaced authentication by **knowing the code**. What is still missing above it is the **web
  client's leg**, which has no authentication of any kind today — and **a page cannot produce an
  assertion**, because the key that signs one is this component's: what a browser needs is a way to
  ask the app, which is question 48's shape and is not built.
- **Revocation**, which §6 of that document names and which nothing here may do: a lost device
  leaves a row that still says *eligible*, and there is nothing in this component that may take an
  identity off a device.
- **Any check against the roll.** Asking would make this a second reader of the roll; the register is
  the one party that answers *may this person vote*, and it refuses what it does not hold.
