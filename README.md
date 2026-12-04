# `epic/` — the identity provider's enrolment side, on a laptop

**Built 2026-12-04.** `epic.lks` is **our substitute for `eParaksts`**, and Karlis' own framing is the
one sentence this component exists under: **it is the application that identifies a person in our
scope.** The Android application is what a student will hold; **this is the same party's enrolment
side driven from a terminal**, so the rest of the chain can be built and rehearsed before any phone
exists.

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
./build.sh                                        # compile and run the format's checks
./enrol.sh keys out/keys                          # the enrolment authority's key, once
./enrol.sh key  out/keys                          # its public half, to PROVISION
./enrol.sh one  out/keys <ELECTION> <CODE>        # enrol one identity
./enrol.sh roll out/keys <ELECTION> ../campus/out/roll.tsv 20
./enrol.sh deliver <REGISTER> out/records/<CODE>.txt
```

| file | what it is |
|---|---|
| `src/.../EnrolmentRecord.java` | the format: **74 fixed big-endian signed bytes** — `0x50`, version, the election, **`code_hash`**, and the day — rendered as text with the clear code beside the hash that was signed |
| `src/.../CheckEnrolment.java` | **what the register forks**, because that tier performs no cryptography (question 43). Exit 0 accepted, 1 refused, and *unreadable* is its own verdict |
| `src/.../Enrol.java` | binds a device key to one code, records the binding **here and nowhere else**, and signs the mark |
| `src/.../Keys.java` | the authority key, and it **refuses to replace one** |
| `test/.../EnrolmentRecordTest.java` | **18 checks, 0 failures** — the layout, the round trip, and six refusals |

## The three things the format refuses, and why each one is in the test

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
- **The assertion that authenticates a voter** — step 4 of §9's flow: *this code authenticated, for
  this election*, signed by `epic` and verified by `roles/identity` under a provisioned key. **That
  is the next increment**, and it is the piece that replaces today's authentication, which is
  **knowing the code**.
- **Any check against the roll.** Asking would make this a second reader of the roll; the register is
  the one party that answers *may this person vote*, and it refuses what it does not hold.
