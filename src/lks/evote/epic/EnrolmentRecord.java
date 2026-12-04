package lks.evote.epic;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.LocalDate;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * AN ENROLMENT RECORD: `epic.lks` telling the roll's holder that one identity on
 * its roll has enrolled a device -- docs/THE-ENROLMENT-SYNC.md, built
 * 2026-12-04.
 *
 * ====================================================================
 * IT IS A MARK AND NOT A VOTER
 * ====================================================================
 *
 * §2 of that document settles the flow: THE REGISTER IS FIRST. The roll exists
 * before anybody enrols, `epic.lks` enrols a code that is ALREADY ON IT, and
 * this record says *that code has enrolled a device*. It cannot create a voter,
 * and the register refuses a code it does not hold -- which is what keeps the
 * identity provider out of the electorate's definition. In the real system
 * PMLP holds the roll and eParaksts attests identity, and a person is on the
 * roll whether or not they ever enrol.
 *
 * WHAT IT DELIBERATELY DOES NOT CARRY, each from §4: no device public key (the
 * register has no use for one and holding it would let the roll's holder
 * recognise a device), no name, no jurisdiction (the register already knows
 * where that code votes, and a record that could state it could change it), and
 * nothing about a ballot, a credential or a tally.
 *
 * ====================================================================
 * THE SIGNED BYTES -- 74, fixed and big-endian
 * ====================================================================
 *
 *     0   1   0x50, the domain tag for an enrolment record
 *     1   1   format version, 0x01
 *     2   32  election -- the SEALED manifest hash, so a record cannot be
 *             replayed into another election
 *     34  32  code_hash -- SHA-256 over the code's UTF-8 bytes
 *     66  8   enrolled_on -- DAYS since 1970-01-01, and a day is not a moment
 *     = 74
 *
 * A FIXED LAYOUT AND NOT JSON, for LOG-SPEC.md §6's reason this project has now
 * written down four times: a canonicalisation step is a thing to get wrong, and
 * the whole value of a signature is that an independent implementation produces
 * the same bytes from the same inputs.
 *
 * THE CODE IS HASHED IN THE SIGNED BYTES AND CLEAR IN THE FILE, which is
 * exactly how PhaseStatement treats a log key: H(key) is signed and the key is
 * published beside it. The verifier recomputes the hash from the clear code, so
 * a record whose two halves disagree does not verify -- and the layout stays
 * fixed-width over an identifier that is text.
 *
 * A DAY AND NOT A TIMESTAMP, for the reason `participation.claimed_on` is a
 * date in the register's own schema: THREAT-MODEL §7.2 treats issuance timing
 * as correlatable with casting, and a time here would be a hint about when
 * somebody did something.
 *
 * NO VOTER'S SECRET IS ANYWHERE IN THIS CLASS. The device key stays with
 * `epic.lks`; what travels is a hash of an identifier that is already on a roll
 * the recipient holds.
 */
public record EnrolmentRecord(
        byte[] election,
        String code,
        LocalDate enrolledOn,
        PublicKey authorityKey,
        byte[] authoritySignature) {

    public static final byte TAG = 0x50;
    public static final byte VERSION = 0x01;
    public static final int SIGNED_LENGTH = 74;
    private static final String ALGORITHM = "Ed25519";

    public EnrolmentRecord {
        if (election.length != 32) {
            throw new IllegalArgumentException("an election is a 32-byte manifest hash");
        }
        if (code == null || code.isBlank()) {
            throw new IllegalArgumentException("an enrolment record names a code");
        }
        // A code with whitespace in it would be a code this format cannot
        // render and parse back, and the register's roll is keyed by it.
        if (!code.equals(code.trim()) || code.chars().anyMatch(Character::isWhitespace)) {
            throw new IllegalArgumentException("a code carries no whitespace: " + code);
        }
    }

    public static byte[] sha256(byte[] of) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(of);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is mandatory in every JRE", e);
        }
    }

    public static byte[] codeHash(String code) {
        return sha256(code.getBytes(StandardCharsets.UTF_8));
    }

    /** The 74 bytes an authority signs. */
    public static byte[] signedBytes(byte[] election, String code, LocalDate enrolledOn) {
        return ByteBuffer.allocate(SIGNED_LENGTH)
                .put(TAG)
                .put(VERSION)
                .put(election)
                .put(codeHash(code))
                .putLong(enrolledOn.toEpochDay())
                .array();
    }

    public byte[] signedBytes() {
        return signedBytes(election, code, enrolledOn);
    }

    public static byte[] sign(PrivateKey key, byte[] election, String code, LocalDate enrolledOn)
            throws GeneralSecurityException {
        Signature signer = Signature.getInstance(ALGORITHM);
        signer.initSign(key);
        signer.update(signedBytes(election, code, enrolledOn));
        return signer.sign();
    }

    /** Verified under the key the RECIPIENT holds, which is the only one that counts. */
    public boolean verify(PublicKey provisioned) {
        try {
            Signature verifier = Signature.getInstance(ALGORITHM);
            verifier.initVerify(provisioned);
            verifier.update(signedBytes());
            return verifier.verify(authoritySignature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** Verified under the key it carries, which proves only internal consistency. */
    public boolean verify() {
        return verify(authorityKey);
    }

    public static PublicKey publicKey(String text) throws GeneralSecurityException {
        String trimmed = text.trim();
        byte[] encoded = trimmed.matches("(?i)[0-9a-f]+")
                ? HexFormat.of().parseHex(trimmed)
                : java.util.Base64.getDecoder().decode(trimmed);
        return KeyFactory.getInstance(ALGORITHM).generatePublic(new X509EncodedKeySpec(encoded));
    }

    private static String hex(byte[] of) {
        return HexFormat.of().formatHex(of).toUpperCase(Locale.ROOT);
    }

    /**
     * The published file. One `key value` line per field, which is the form
     * every other artefact in this repository uses, with the CLEAR code beside
     * the hash that was signed.
     */
    public String render(String note) {
        StringBuilder sb = new StringBuilder();
        sb.append("# AN ENROLMENT RECORD -- docs/THE-ENROLMENT-SYNC.md.\n");
        sb.append("# It says ONE IDENTITY ALREADY ON THE ROLL HAS ENROLLED A DEVICE.\n");
        sb.append("# It cannot create a voter: a code the roll does not hold is refused.\n");
        if (note != null && !note.isEmpty()) {
            for (String line : note.split("\n")) {
                sb.append("# ").append(line).append('\n');
            }
        }
        sb.append("enrolment_record    ").append(VERSION).append('\n');
        sb.append("election            ").append(hex(election)).append('\n');
        sb.append("code                ").append(code).append('\n');
        sb.append("code_hash           ").append(hex(codeHash(code))).append('\n');
        sb.append("enrolled_on         ").append(enrolledOn).append('\n');
        sb.append("authority_key       ").append(hex(authorityKey.getEncoded())).append('\n');
        sb.append("authority_signature ").append(hex(authoritySignature)).append('\n');
        sb.append("# THE DEVICE KEY IS NOT HERE AND NEVER WILL BE: the register has no\n");
        sb.append("# use for one, and holding it would let the roll's holder recognise a\n");
        sb.append("# device. It stays with epic.lks (THE-ENROLMENT-SYNC.md section 4).\n");
        return sb.toString();
    }

    public static EnrolmentRecord parse(Path file) throws IOException, GeneralSecurityException {
        Map<String, String> f = new LinkedHashMap<>();
        for (String line : Files.readString(file, StandardCharsets.UTF_8).split("\n")) {
            String trimmed = line.strip();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            String[] part = trimmed.split("\\s+", 2);
            if (part.length == 2) {
                f.put(part[0], part[1].strip());
            }
        }
        for (String required : List.of("enrolment_record", "election", "code", "code_hash",
                "enrolled_on", "authority_key", "authority_signature")) {
            if (!f.containsKey(required)) {
                throw new IllegalArgumentException("the record carries no " + required);
            }
        }
        if (!f.get("enrolment_record").equals(String.valueOf((int) VERSION))) {
            throw new IllegalArgumentException("this reader knows version " + VERSION
                    + " and the record says " + f.get("enrolment_record"));
        }
        String code = f.get("code");
        byte[] declared = HexFormat.of().parseHex(f.get("code_hash").toLowerCase(Locale.ROOT));
        if (!java.util.Arrays.equals(declared, codeHash(code))) {
            // THE TWO HALVES OF THE CODE MUST AGREE, and this is not a
            // formality: the signature covers the hash, so a file whose clear
            // code was edited would otherwise verify while naming somebody
            // else.
            throw new IllegalArgumentException("code_hash is not the hash of code: the clear"
                    + " identifier and the signed one are different people");
        }
        return new EnrolmentRecord(
                HexFormat.of().parseHex(f.get("election").toLowerCase(Locale.ROOT)),
                code,
                LocalDate.parse(f.get("enrolled_on")),
                publicKey(f.get("authority_key")),
                HexFormat.of().parseHex(f.get("authority_signature").toLowerCase(Locale.ROOT)));
    }
}
