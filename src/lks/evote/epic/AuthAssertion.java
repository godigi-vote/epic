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
 * docs/THE-ENROLMENT-SYNC.md §9, built 2026-12-05.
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
 * THE SIGNED BYTES -- 82, fixed and big-endian
 * ====================================================================
 *
 *     0   1   0x51, the domain tag for an authentication assertion
 *     1   1   format version, 0x01
 *     2   32  election -- the SEALED manifest hash
 *     34  32  code_hash -- SHA-256 over the code's UTF-8 bytes
 *     66  8   asserted_at -- MILLISECONDS since 1970-01-01T00:00:00Z
 *     = 82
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
 * WHAT IT DOES NOT PROVE, named here because the honest limit belongs beside
 * the format: AN INTERCEPTED ASSERTION IS REPLAYABLE INSIDE ITS LIFETIME. There
 * is no nonce in these bytes, because a nonce is worth nothing unless the
 * relying party REMEMBERS which ones it issued and spends them -- and that
 * memory is the retention decision 11 forbids this one component to acquire.
 * That trade is question 78 and it is not mine to settle; the version byte
 * above is how a single-use assertion arrives if it is settled the other way.
 */
public record AuthAssertion(
        byte[] election,
        String code,
        Instant assertedAt,
        PublicKey providerKey,
        byte[] providerSignature) {

    public static final byte TAG = 0x51;
    public static final byte VERSION = 0x01;
    public static final int SIGNED_LENGTH = 82;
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
    }

    /** The 82 bytes a provider signs. */
    public static byte[] signedBytes(byte[] election, String code, Instant assertedAt) {
        return ByteBuffer.allocate(SIGNED_LENGTH)
                .put(TAG)
                .put(VERSION)
                .put(election)
                .put(EnrolmentRecord.codeHash(code))
                .putLong(assertedAt.toEpochMilli())
                .array();
    }

    public byte[] signedBytes() {
        return signedBytes(election, code, assertedAt);
    }

    public static byte[] sign(PrivateKey key, byte[] election, String code, Instant assertedAt)
            throws GeneralSecurityException {
        Signature signer = Signature.getInstance(ALGORITHM);
        signer.initSign(key);
        signer.update(signedBytes(election, code, assertedAt));
        return signer.sign();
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
        sb.append("# AN AUTHENTICATION ASSERTION -- docs/THE-ENROLMENT-SYNC.md section 9.\n");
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
        sb.append("asserted_at        ").append(assertedAt).append('\n');
        sb.append("provider_key       ").append(hex(providerKey.getEncoded())).append('\n');
        sb.append("provider_signature ").append(hex(providerSignature)).append('\n');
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
                "asserted_at", "provider_key", "provider_signature")) {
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
                Instant.parse(f.get("asserted_at")),
                EnrolmentRecord.publicKey(f.get("provider_key")),
                HexFormat.of().parseHex(f.get("provider_signature").toLowerCase(Locale.ROOT)));
    }

    public static AuthAssertion parse(Path file) throws IOException, GeneralSecurityException {
        return parse(Files.readString(file, StandardCharsets.UTF_8));
    }
}
