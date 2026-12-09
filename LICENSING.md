# Licensing

**Apache License 2.0 as the open half, and commercial terms on request** —
[`LICENSE`](LICENSE), with [`NOTICE`](NOTICE) carried downstream as §4 of that licence requires.

| | |
|---|---|
| **the open half** | **Apache License 2.0** |
| **the other half** | **commercial terms on request.** Not drafted; there is nothing to sell yet |
| **published?** | **no, and that is the decision** — [nothing here has reached anybody, so every option stays open](#decided-2026-12-05--the-terms-stay-as-carried-and-this-is-not-published-yet) |
| **copyright holder** | **SIA LK Solutions**, reg. **40203383781**, 2026 — the economic rights were assigned by the author on **2026-12-10**, the same instrument that covers `evote.lks`. **Authorship, and the moral rights, remain Kārlis Laganovskis's** |
| **written by** | not a lawyer |

## Why these terms and not a choice made freshly

**This code was written under them.** It was built inside `evote.lks` on 2026-12-04 and 2026-12-05,
under that project's question 59 — a dual licence with Apache-2.0 as the open half — and it became a
separate product on 2026-12-05 under that project's question 77. **Carrying the licence across is
not a decision; it is the absence of one.** Re-licensing code that has already been published under
a licence is a thing to do deliberately or not at all, and nothing about moving a directory makes it
deliberate.

**Why Apache-2.0 rather than MIT is `evote.lks`'s argument and it applies here unchanged:** MIT
grants no patent licence and Apache-2.0 does, so outbound we can offer better than we received. For
identity software that somebody is asked to trust, offering a patent grant is part of being
trustworthy.

## DECIDED 2026-12-05 — the terms stay as carried, and THIS IS NOT PUBLISHED YET

**`evote.lks` question 79, answered.** The licence stays as carried — Apache-2.0 as the open half,
commercial terms on request — **and the thing that actually protects the option is that nothing here
has been published.**

**Karlis asked for something else first, and it is worth recording because the answer is instructive:**
*"epic.lks may be used in other projects. it is almost isolated and it can be developed to something
[bigger] in future. Can we put the epic.lks as free-to-use in scope of evote staging, but limit its
usage in this scope?"*

### Why a field-of-use limit is the wrong instrument

**A licence that says *free, but only for `evote.lks` staging* is three bad things at once:**

- **It is not open source**, by definition. The Open Source Definition's clause 6 forbids
  discrimination against fields of endeavour, so such a licence could not be called open — and
  "source-available with a usage restriction" is a category readers discount heavily.
- **It would have to be bespoke**, which means a lawyer, for a component with no revenue attached to
  it. Apache-2.0 cannot be narrowed by adding a sentence; a restricted licence is a different
  document.
- **AND IT CONTRADICTS THE REASON THIS REPOSITORY EXISTS.** Question 77 moved this out because *an
  identity provider is a different product with a different audience*. A field-of-use limit to one
  election system's staging **destroys exactly that**: it would make this a component of `evote.lks`
  again, in everything but directory.

### What achieves the same thing, better and for nothing

**NOT PUBLISHING IT.** There is no remote, no copy in anybody's hands, and therefore **no grant has
reached anybody** — so every option is still open, including a restrictive one, a dual one, or a
commercial one with no open half at all. `evote.lks`'s own `LICENSING.md` has the rule: *"we can
change it later" is true forwards and false backwards.*

**So `epic.lks` is deliberately NOT in the first publication.** `evote.lks`'s
`publication/include` does not list it and must not: it is a different repository, and publishing it
is a separate decision nobody has taken.

**What that buys, concretely:** if this is ever developed into a product of its own — which is the
possibility the question was really about — **the terms are chosen then, with the full range still
available**, rather than inherited from a staging stand-in's licence file. The Apache-2.0 header in
this repository binds nobody today because nobody has received it.

**And when it IS published, the choice to make is the one question 79 framed:** same terms, or
Apache-2.0 alone with no commercial half. **Apache-2.0 alone is the likelier right answer for a
product that gets integrated against** — an integrator wants to know the terms will not change under
them, and a dual licence is the shape that makes somebody wonder. That is a decision for the day it
has an integrator, and it is recorded here so it is taken rather than drifted into.

### What is true today, in one line

**A staging stand-in, licensed as carried, published nowhere, and binding nobody.**

## This was not drafted by a lawyer

The licence text is the Apache Software Foundation's, unmodified. Everything around it in this file
is a non-lawyer's reasoning about which licence to apply, and it is not legal advice. **The terms
that bind are in [`LICENSE`](LICENSE).**
