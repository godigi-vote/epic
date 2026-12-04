package lks.evote.epic;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * AN AUTHENTICATION ASSERTION: `epic.lks` telling a relying party that one
 * enrolled identity authenticated, for one election -- step 4 of
 * FORMATS.md §3, built 2026-12-05.
 *
 * ====================================================================
 * IT IS THE PROVIDER'S WORD AND NOT A DEVICE'S
 * ====================================================================
 *
 * §9's architectural point is the whole shape of this class: `roles/identity`
 * must NOT verify a device signature. In the real system eParaksts
 * authenticates a person and returns an assertion, and our side verifies THE
 * PROVIDER's signature rather than a citizen's key. So the device's proof of
 * possession is DeviceProof, it is checked by `epic.lks` against the binding
 * `epic.lks` itself recorded at enrolment, AND IT NEVER LEAVES THIS COMPONENT.
 * What travels is this: one signature from one key the relying party was
 * provisioned with, which is exactly what it will verify when eParaksts
 * replaces the stand-in.
 *
 * WHAT IT REPLACES, and this is the increment's reason for existing:
 * authentication was KNOWING THE CODE. `roles/identity` took a bare `code`,
 * looked it up and attested an age, so the roll -- a file -- was a list of
 * everybody's credentials. An assertion cannot be produced without the device
 * key `Enrol` bound to that code.
 *
 * ====================================================================
 * THE SIGNED BYTES -- 106, fixed and big-endian
 * ====================================================================
 *
 *     0   1   0x51, the domain tag for an authentication assertion
 *     1   1   format version, 0x02
 *     2   32  election -- the SEALED manifest hash
 *     34  32  code_hash -- SHA-256 over the code's UTF-8 bytes
 *     66  32  challenge -- 32 bytes THE RELYING PARTY MINTED
 *     98  8   asserted_at -- MILLISECONDS since 1970-01-01T00:00:00Z
 *     = 106
 *
 * VERSION 1 WAS 82 BYTES AND HAD NO CHALLENGE, and nothing produces or accepts
 * one now: `parse` refuses it by name, which is the whole job of a version byte.
 * A v1 assertion was FRESH and not SINGLE-USE, so an intercepted one
 * authenticated its holder for the rest of its life -- and accepting one here
 * would be the weak path left open while the format said otherwise, which is
 * the mistake this version exists to avoid repeating.
 *
 * A DIFFERENT TAG FROM AN ENROLMENT RECORD'S 0x50, AND THAT IS LOAD-BEARING
 * RATHER THAN TIDY: the two artefacts go to two parties, and a tag that was
 * shared would let a record delivered to one be presented to the other. The
 * two are also signed by TWO KEYS (Keys.java says why), so the separation is
 * belt and braces -- a reader should not have to establish which of the two
 * controls is doing the work.
 *
 * A MOMENT HERE AND A DAY IN AN ENROLMENT RECORD, which looks inconsistent and
 * is not. An enrolment record is stored by the register, so a time in it would
 * be a retained hint about when somebody enrolled (THREAT-MODEL §7.2, the same
 * reason `participation.claimed_on` is a date). AN ASSERTION IS NOT STORED BY
 * ANYBODY -- decision 11 says the relying party retains nothing, not even a log
 * line -- and its whole value is FRESHNESS, which a date cannot express. So the
 * field that would be a hint if it were kept is the field this artefact cannot
 * do without, and nothing keeps it.
 *
 * WHAT IT DELIBERATELY DOES NOT CARRY: no device public key (§4, and the
 * relying party has no use for one), no name, no age -- the age is the
 * PROVIDER'S STORE's answer and not the device's, and a device that could
 * assert an age could assert the wrong one -- and nothing about a ballot, a
 * credential or a tally.
 *
 * ====================================================================
 * WHAT THE CHALLENGE BUYS, AND IT IS NOT ONLY REPLAY
 * ====================================================================
 *
 * A NONCE IS WORTH NOTHING UNLESS THE RELYING PARTY REMEMBERS WHICH ONES IT
 * ISSUED AND SPENDS THEM, so these 32 bytes are half of a mechanism whose other
 * half is on the other side. What the pair buys:
 *
 *   - REPLAY: an intercepted assertion is worthless, because the challenge it
 *     answers has already been spent by the presentation that was intercepted.
 *   - AND RELAY, which is the attack somebody actually mounts: a page that
 *     tricks a person into authenticating cannot forward the result, because
 *     the challenge inside it is one the ATTACKER was issued and the attacker's
 *     own session is the only one it fits.
 *
 * THE RELYING PARTY MINTS IT AND THIS SIDE ONLY SIGNS OVER IT. A challenge
 * `epic.lks` chose for itself would prove nothing at all -- it is the one field
 * in this layout whose value must come from the party being convinced.
 *
 * AND THE DEVICE SIGNS OVER IT TOO (DeviceProof), which is what makes the chain
 * hold: without that, `epic.lks` could answer a challenge the device never saw,
 * and the whole mechanism would attest the provider's liveness rather than the
 * person's.
 */
public record AuthAssertion(
        byte[] election,
        String code,
        byte[] challenge,
        Instant assertedAt,
        PublicKey providerKey,
        byte[] providerSignature) {

    public static final byte TAG = 0x51;
    public static final byte VERSION = 0x02;
    public static final int SIGNED_LENGTH = 106;
    public static final int CHALLENGE_LENGTH = 32;
    private static final String ALGORITHM = "Ed25519";

    public AuthAssertion {
        if (election.length != 32) {
            throw new IllegalArgumentException("an election is a 32-byte manifest hash");
        }
        if (code == null || code.isBlank()) {
            throw new IllegalArgumentException("an assertion names a code");
        }
        if (!code.equals(code.trim()) || code.chars().anyMatch(Character::isWhitespace)) {
            throw new IllegalArgumentException("a code carries no whitespace: " + code);
        }
        // A SHORT CHALLENGE IS NOT A CHALLENGE. The layout is fixed-width, so a
        // wrong length could not be signed at all -- but refusing it here says
        // which field was wrong instead of leaving a caller with a buffer
        // exception from ByteBuffer.put.
        if (challenge == null || challenge.length != CHALLENGE_LENGTH) {
            throw new IllegalArgumentException("a challenge is " + CHALLENGE_LENGTH
                    + " bytes minted by the relying party, and this one is "
                    + (challenge == null ? "absent" : challenge.length + " bytes"));
        }
    }

    /** The 106 bytes a provider signs. */
    public static byte[] signedBytes(byte[] election, String code, byte[] challenge,
            Instant assertedAt) {
        return ByteBuffer.allocate(SIGNED_LENGTH)
                .put(TAG)
                .put(VERSION)
                .put(election)
                .put(EnrolmentRecord.codeHash(code))
                .put(challenge)
                .putLong(assertedAt.toEpochMilli())
                .array();
    }

    public byte[] signedBytes() {
        return signedBytes(election, code, challenge, assertedAt);
    }

    public static byte[] sign(PrivateKey key, byte[] election, String code, byte[] challenge,
            Instant assertedAt) throws GeneralSecurityException {
        Signature signer = Signature.getInstance(ALGORITHM);
        signer.initSign(key);
        signer.update(signedBytes(election, code, challenge, assertedAt));
        return signer.sign();
    }

    /**
     * IS THIS THE CHALLENGE THE RECIPIENT MINTED? A constant-time comparison,
     * because this is a secret-shaped value being compared against one an
     * attacker supplied -- the same reason MessageDigest.isEqual exists.
     */
    public boolean answers(byte[] minted) {
        return minted != null && java.security.MessageDigest.isEqual(challenge, minted);
    }

    /** Verified under the key the RECIPIENT holds, which is the only one that counts. */
    public boolean verify(PublicKey provisioned) {
        try {
            Signature verifier = Signature.getInstance(ALGORITHM);
            verifier.initVerify(provisioned);
            verifier.update(signedBytes());
            return verifier.verify(providerSignature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** Verified under the key it carries, which proves only internal consistency. */
    public boolean verify() {
        return verify(providerKey);
    }

    /**
     * FRESH, which for this artefact is as much of the check as the signature.
     *
     * TWO-SIDED ON PURPOSE. An assertion older than `life` is stale, and one
     * whose `asserted_at` is in the FUTURE is refused too -- not as an attack
     * but because it is the only evidence a relying party will ever get that
     * the two clocks disagree, and a provider running fast would otherwise hand
     * out assertions that live longer than anybody chose. `skew` is how much
     * disagreement is tolerated before that is said out loud.
     */
    public boolean fresh(Instant now, Duration life, Duration skew) {
        if (assertedAt.isAfter(now.plus(skew))) {
            return false;
        }
        return !assertedAt.isBefore(now.minus(life));
    }

    public Duration age(Instant now) {
        return Duration.between(assertedAt, now);
    }

    private static String hex(byte[] of) {
        return HexFormat.of().formatHex(of).toUpperCase(Locale.ROOT);
    }

    /**
     * The published file -- one `key value` line per field, the form every other
     * artefact in this repository uses, with the CLEAR code beside the hash that
     * was signed.
     */
    public String render(String note) {
        StringBuilder sb = new StringBuilder();
        sb.append("# AN AUTHENTICATION ASSERTION -- epic.lks FORMATS.md section 3.\n");
        sb.append("# It says ONE ENROLLED IDENTITY AUTHENTICATED TO epic.lks, for ONE\n");
        sb.append("# election. It says NOTHING about eligibility and nothing about age:\n");
        sb.append("# the roll answers the first and the provider's own store the second.\n");
        if (note != null && !note.isEmpty()) {
            for (String line : note.split("\n")) {
                sb.append("# ").append(line).append('\n');
            }
        }
        sb.append("auth_assertion     ").append(VERSION).append('\n');
        sb.append("election           ").append(hex(election)).append('\n');
        sb.append("code               ").append(code).append('\n');
        sb.append("code_hash          ").append(hex(EnrolmentRecord.codeHash(code))).append('\n');
        sb.append("challenge          ").append(hex(challenge)).append('\n');
        sb.append("asserted_at        ").append(assertedAt).append('\n');
        sb.append("provider_key       ").append(hex(providerKey.getEncoded())).append('\n');
        sb.append("provider_signature ").append(hex(providerSignature)).append('\n');
        sb.append("# THE CHALLENGE ABOVE WAS MINTED BY THE RECIPIENT, not by epic.lks: a\n");
        sb.append("# nonce the asserting party chose for itself would prove nothing. It is\n");
        sb.append("# SINGLE-USE on that side, so this file is worthless once presented.\n");
        sb.append("# THE DEVICE'S OWN PROOF IS NOT HERE AND NEVER TRAVELS: epic.lks\n");
        sb.append("# checked it against the binding epic.lks recorded at enrolment, and a\n");
        sb.append("# relying party that verified a citizen's key would be a relying party\n");
        sb.append("# that had to hold one (section 9's architectural point).\n");
        return sb.toString();
    }

    public static AuthAssertion parse(String text) throws GeneralSecurityException {
        Map<String, String> f = new LinkedHashMap<>();
        for (String line : text.split("\n")) {
            String trimmed = line.strip();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            String[] part = trimmed.split("\\s+", 2);
            if (part.length == 2) {
                f.put(part[0], part[1].strip());
            }
        }
        for (String required : List.of("auth_assertion", "election", "code", "code_hash",
                "challenge", "asserted_at", "provider_key", "provider_signature")) {
            if (!f.containsKey(required)) {
                throw new IllegalArgumentException("the assertion carries no " + required);
            }
        }
        if (!f.get("auth_assertion").equals(String.valueOf((int) VERSION))) {
            throw new IllegalArgumentException("this reader knows version " + VERSION
                    + " and the assertion says " + f.get("auth_assertion"));
        }
        String code = f.get("code");
        byte[] declared = HexFormat.of().parseHex(f.get("code_hash").toLowerCase(Locale.ROOT));
        if (!java.util.Arrays.equals(declared, EnrolmentRecord.codeHash(code))) {
            // THE TWO HALVES OF THE CODE MUST AGREE, for the reason
            // EnrolmentRecord gives and which is sharper here: the signature
            // covers the hash, so an edited clear code would verify while
            // telling the relying party that SOMEBODY ELSE authenticated.
            throw new IllegalArgumentException("code_hash is not the hash of code: the clear"
                    + " identifier and the signed one are different people");
        }
        return new AuthAssertion(
                HexFormat.of().parseHex(f.get("election").toLowerCase(Locale.ROOT)),
                code,
                HexFormat.of().parseHex(f.get("challenge").toLowerCase(Locale.ROOT)),
                Instant.parse(f.get("asserted_at")),
                EnrolmentRecord.publicKey(f.get("provider_key")),
                HexFormat.of().parseHex(f.get("provider_signature").toLowerCase(Locale.ROOT)));
    }

    public static AuthAssertion parse(Path file) throws IOException, GeneralSecurityException {
        return parse(Files.readString(file, StandardCharsets.UTF_8));
    }
}
