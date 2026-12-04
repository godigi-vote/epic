# `epic.lks` — the formats, normatively

**This file is the seam.** `epic.lks` produces three signed artefacts and publishes the bytes of all
three, because **the whole value of a fixed layout is that an independent implementation produces the
same bytes from the same inputs** — and a format described by the party that consumes it is a format
that drifts the day they disagree.

**Written 2026-12-05, when this became a separate product.** Until then these tables lived in the
relying party's own design document (`evote.lks`'s `docs/THE-ENROLMENT-SYNC.md` §4 and §9), which was
correct while both sides were one repository and is the wrong place now: **the flow is the relying
party's and the format is the provider's.** That document keeps the flow — the register is first, a
code off the roll is refused, enrolment closes when issuance opens, who verifies what — and points
here for the bytes.

**WHAT IS NOT NEGOTIABLE FROM THE OTHER SIDE.** A relying party may choose its own freshness window,
its own quorum of nothing, and whether it accepts assertions at all. It may not choose a different
layout, a different tag, or a different hash: those are this file's, and a change to any of them is a
version byte.

---

## 1. Three artefacts, three domain tags, and the tags are load-bearing

| tag | artefact | who signs it | who verifies it | does it travel? |
|---|---|---|---|---|
| **`0x50`** | **an enrolment record** — *this code has enrolled a device* | the **enrolment** key | the roll's holder, once | **yes**, to the register |
| **`0x51`** | **an authentication assertion** — *this code authenticated, for this election* | the **assertion** key | the relying party, per session | **yes**, to the identity role |
| **`0x52`** | **a device proof** — possession of the key bound at enrolment | the **device** key | `epic.lks` itself | **NO. It never leaves this component** |

**A SHARED TAG WOULD BE THE WHOLE VULNERABILITY, so there isn't one.** The three go to three
audiences, and two of them are signed by keys an operator provisions separately. A tag that was
shared would let an artefact produced for one recipient be presented to another — and the tag is the
separation **that does not depend on key hygiene**, which is why it is first in every layout rather
than implied by context.

**TWO KEYS, TWO RECIPIENTS, AND THEY ARE NOT INTERCHANGEABLE.** `enrolment` is provisioned into the
roll's holder and `assertion` into the identity role. The reason for two is not that one could forge
the other — the tags prevent that — it is that **retiring one must not silently invalidate the
other**, and an operator who rotates a key should not discover the coupling when a student cannot log
in.

---

## 2. `0x50` — an enrolment record, 74 signed bytes

```
offset  len  field
     0    1  0x50          the domain tag
     1    1  0x01          format version
     2   32  election      the SEALED manifest hash of the election it is for
    34   32  code_hash     SHA-256 over the code's UTF-8 bytes
    66    8  enrolled_on   DAYS since 1970-01-01, big-endian signed
            = 74
```

Signed with **Ed25519** over exactly those 74 bytes, by the **enrolment** key.

**A DAY AND NOT A MOMENT.** This artefact is **stored** by the roll's holder, so a time in it would
be a retained hint about when somebody enrolled. A day is the coarsest thing that still answers *has
this code enrolled*.

**IT IS A MARK AND NOT A VOTER.** It says a code **already on a roll** has enrolled a device. It
cannot create a voter, it carries no jurisdiction (the roll's holder already knows where that code
votes, and a record that could state it could change it), and **no device public key is in it** — the
holder has no use for one, and holding it would let them recognise a device.

---

## 3. `0x51` — an authentication assertion, 82 signed bytes

```
offset  len  field
     0    1  0x51          the domain tag
     1    1  0x01          format version
     2   32  election      the SEALED manifest hash
    34   32  code_hash     SHA-256 over the code's UTF-8 bytes
    66    8  asserted_at   MILLISECONDS since 1970-01-01T00:00:00Z, big-endian signed
            = 82
```

Signed with **Ed25519** over exactly those 82 bytes, by the **assertion** key.

**A MOMENT HERE WHERE §2 CARRIES A DAY**, which looks inconsistent and is not. An assertion is stored
by nobody and **its whole value is freshness**, which a date cannot express. The field that would be
a retained hint if it were kept is the field this artefact cannot do without, and nothing keeps it.

**IT CARRIES NO AGE AND NO ENTITLEMENT.** A device that could assert an age could assert the wrong
one; a provider that asserted entitlement would be answering the roll holder's question. This says
one thing: *this code authenticated to this provider, for this election, at this moment.*

**WHAT A VERIFIER MUST DO WITH IT, all four**: verify under the key **it was provisioned with** (not
the key the artefact carries — that proves only internal consistency); **compare** the election
rather than trust the field; bound the age **in both directions**, because an assertion from the
future is the only evidence a recipient gets that two clocks disagree; and recompute `code_hash` from
the clear code.

### Version 2, and what it adds

**`auth_assertion 2` adds a 32-byte challenge** minted by the relying party, which is what makes an
assertion single-use rather than merely fresh — `evote.lks` question 78. A version-1 reader refuses a
version-2 artefact and the reverse, by name, which is what the version byte is for.

---

## 4. `0x52` — a device proof, 82 signed bytes, and it goes nowhere

```
offset  len  field
     0    1  0x52          the domain tag
     1    1  0x01          format version
     2   32  election      the SEALED manifest hash
    34   32  code_hash     SHA-256 over the code's UTF-8 bytes
    66    8  proved_at     MILLISECONDS since the epoch, big-endian signed
            = 82
```

Signed with **Ed25519** by the **device** key, and **verified against the public half recorded at
enrolment** — never against the key that signed it, which would be a program agreeing with itself.

**WHY A RELYING PARTY NEVER SEES ONE.** In the real system a national provider authenticates the
person and the relying party verifies **the provider's** assertion, not a citizen's key. This
provider keeps that division exactly, and three things follow: nobody downstream holds a device key;
nobody re-implements identity assurance; and **what is weak is weak in one place**, which is what
lets *a stand-in identity is not an identity* attach to a single component.

---

## 5. The text envelope, and why the bytes are rebuilt rather than parsed out

Every artefact that travels is rendered as **one `key value` line per field**, with comments on `#`
lines, and **the clear code beside the hash that was signed**:

```
auth_assertion     1
election           8EB0852651B1F4E7...
code               991218-23663
code_hash          A3F1...
asserted_at        2026-12-05T09:14:02.037Z
provider_key       302A300506032B6570032100...
provider_signature 7C0E...
```

**A reader REBUILDS the signed bytes from the parsed fields and verifies over those**, which is the
only thing that makes a text envelope safe.

**AND THE TWO HALVES OF THE CODE MUST AGREE.** The signature covers `code_hash`, so **a file whose
clear `code` was edited would verify under the key that signed it while naming somebody else.**
`parse` refuses such a file rather than trusting the signature — *the clear identifier and the signed
one are different people* — and that refusal is a check in the suite rather than a convention.

**Hex is uppercase on output and accepted in either case on input.** A public key may be base64 or
hex. **A key is MATERIAL and never a file path** in any argument to a verifier: a relying party's
configuration carries a public key, and a verifier that demanded a file would make every caller write
one out first.

---

## 6. What this file does NOT define, and the omissions are the design

- **Who may enrol.** The roll's holder answers that, by refusing a code it does not hold.
- **When enrolment closes.** The relying party's phase rule, not a field here.
- **How long an assertion lives.** The relying party's choice, provisioned on its side. This file
  says the timestamp's units and that the bound is two-sided.
- **Revocation.** Not built, and nothing in these formats can take an identity off a device.
- **Whether an assertion may be presented twice.** `evote.lks` question 78, and §3's version 2 is how
  the answer arrives.

---

## 7. A note on the paths these sources name

**The class comments in `src/` refer to `roles/identity`, `roles/register/standin`, `roles/manifest`,
`publish/close.sh`, `docs/STATUS.md` and numbered questions and decisions. Those are all
`evote.lks`'s** — the one relying party that exists, at `../evote.lks` — and they are left unqualified
in prose because that is where the reasoning happened and a rewritten citation is a citation nobody
can check.

**What IS qualified is every line an operator acts on**: where to provision a key, and what to run.
Those name the repository, because an operator holding a public key and no map should not have to
guess which tree a path belongs to.
