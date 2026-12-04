package lks.evote.epic;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/**
 * ONE-TIME ENROLMENT VOUCHERS: the organiser's half of an enrolment, and the
 * thing that makes a handover auditable by the person who performed it.
 *
 * ====================================================================
 * WHY THIS EXISTS, AND THE OBJECTION THAT WAS OVERRULED
 * ====================================================================
 *
 * evote.lks question 76, decided 2026-12-05: the roll authorises and AN
 * IN-PERSON ONE-TIME CODE CARRIES THE HANDOVER. Before it, `epic.lks` would
 * enrol any code that was on the roll, so what the staged election could claim
 * was *a device bound to a code that was on the roll* and NOT *a device handed
 * to the person that code names*.
 *
 * THE OBJECTION, recorded because it was raised before the answer and lost:
 * this project had already refused a bearer token for enrolment DELIVERY, in
 * these words -- *a signature survives being forwarded; a bearer token
 * forwarded is a bearer token lost* -- and a voucher is a bearer secret doing
 * enrolment AUTHORISATION, which is the same shape one layer up. The
 * alternative offered was a witnessed procedure with no secret at all.
 *
 * IT WAS OVERRULED FOR A MECHANISM, AND THAT IS THE RIGHT AXIS. A procedure is
 * a control only while somebody follows it, and nothing afterwards can tell
 * whether they did; a redeemed voucher leaves a record in the thing that
 * checked it. "We would never do that" is not a property and a non-zero exit
 * is.
 *
 * ====================================================================
 * EACH VOUCHER IS BOUND TO ONE ROLL CODE, AND THAT IS NOT OPTIONAL
 * ====================================================================
 *
 * A voucher redeemable for ANY code would be strictly worse than the bearer
 * risk the objection priced: a stolen one would enrol as WHOEVER THE THIEF
 * NAMES. Bound, the honest sentence is the one the answer used -- *whoever
 * takes it enrols as THAT voter* -- which is one person, in person, once.
 *
 * ====================================================================
 * THE STORE HOLDS HASHES AND NOT SECRETS
 * ====================================================================
 *
 * `vouchers.tsv` carries `code`, `H(code | secret)`, the day it was issued and
 * the day it was redeemed. SO THIS PROGRAM CANNOT PRINT A VOUCHER TWICE: the
 * handout list is written once, by the act that minted it, and an organiser who
 * loses it issues new vouchers rather than recovering old ones. A list that can
 * be reprinted is a list that can be handed over twice.
 *
 * THE HASH IS BOUND TO THE CODE so that one leaked store cannot be attacked
 * against every entry at once. WHAT IT IS NOT: a password hash. A voucher is 60
 * bits from SecureRandom, so there is no dictionary to resist and an offline
 * search for one entry is 2^60 -- adequate because a voucher is single-use,
 * names one person, and exists for the days before an election rather than
 * forever. A REAL DEPLOYMENT WANTS A KDF HERE, and the reason this one does not
 * have it is that reason and not an oversight.
 *
 * AND THERE IS NO ONLINE GUESSING SURFACE TODAY, because redemption happens in
 * a program on the organiser's laptop. The day a phone redeems against a
 * service, that service needs a rate limit -- which is a thing to build and is
 * named here rather than discovered then.
 */
public final class Vouchers {

    /**
     * CROCKFORD'S BASE32 ALPHABET: no I, no L, no O, no U. A voucher is read
     * off paper by one person and typed into a device by another, so the
     * characters that get transcribed wrongly are the ones to leave out --
     * and `normalise` below maps the mistakes that remain.
     */
    private static final String ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    /** 12 characters of base32, which is 60 bits. */
    private static final int LENGTH = 12;

    /** Printed in groups of four, because a person has to read it aloud. */
    private static final int GROUP = 4;

    private static final SecureRandom RANDOM = new SecureRandom();

    private Vouchers() {
    }

    public static Path file(Path keyDir) {
        return keyDir.resolve("vouchers.tsv");
    }

    /** A new secret, grouped for a human. */
    public static String mint() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < LENGTH; i++) {
            if (i > 0 && i % GROUP == 0) {
                sb.append('-');
            }
            sb.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
        }
        return sb.toString();
    }

    /**
     * WHAT A TYPED VOUCHER MEANS, whatever case and grouping it arrives in.
     * Crockford's own substitutions: O is zero, I and L are one. Dashes and
     * spaces are presentation and carry nothing.
     *
     * THE NORMALISATION IS PART OF THE SECRET'S DEFINITION and not a
     * convenience: the hash is over the normalised form, so a voucher typed
     * `k7m4 9qrx 2tpb` and one typed `K7M4-9QRX-2TPB` are the same voucher.
     * An implementation that normalised differently would refuse valid ones.
     */
    public static String normalise(String typed) {
        StringBuilder sb = new StringBuilder();
        for (char c : typed.toUpperCase(Locale.ROOT).toCharArray()) {
            switch (c) {
                case '-', ' ', '\t' -> { }
                case 'O' -> sb.append('0');
                case 'I', 'L' -> sb.append('1');
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    /** H(code | secret), hex. Bound to the code so one store is not one search. */
    public static String hash(String code, String secret) {
        return HexFormat.of().formatHex(EnrolmentRecord.sha256(
                (code + "|" + normalise(secret)).getBytes(StandardCharsets.UTF_8)));
    }

    /** One line of the store. `redeemedOn` is null until it is spent. */
    public record Voucher(String code, String hash, LocalDate issuedOn, LocalDate redeemedOn) {
        public boolean spent() {
            return redeemedOn != null;
        }
    }

    public static List<Voucher> read(Path keyDir) throws IOException {
        List<Voucher> all = new ArrayList<>();
        Path tsv = file(keyDir);
        if (!Files.exists(tsv)) {
            return all;
        }
        for (String line : Files.readString(tsv, StandardCharsets.UTF_8).split("\n")) {
            String trimmed = line.strip();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            String[] f = trimmed.split("\t");
            if (f.length < 3) {
                throw new IllegalArgumentException(tsv + " has a line with " + f.length
                        + " fields: " + trimmed);
            }
            all.add(new Voucher(f[0], f[1], LocalDate.parse(f[2]),
                    f.length > 3 && !f[3].isEmpty() ? LocalDate.parse(f[3]) : null));
        }
        return all;
    }

    /**
     * The voucher for one code, or null. A CODE WITH TWO VOUCHERS IS A REFUSAL
     * and not a choice between them: `issue` refuses to mint a second, so two
     * lines mean the file was edited or two organisers' files were
     * concatenated, and nothing here can tell which one was handed over.
     */
    public static Voucher of(Path keyDir, String code) throws IOException {
        List<Voucher> found = read(keyDir).stream().filter(v -> v.code().equals(code)).toList();
        if (found.isEmpty()) {
            return null;
        }
        if (found.size() > 1) {
            throw new IllegalArgumentException(code + " has " + found.size() + " vouchers in "
                    + file(keyDir) + ", and nothing here can tell which one was handed over:"
                    + " refusing rather than taking the last line");
        }
        return found.get(0);
    }

    private static void rewrite(Path keyDir, List<Voucher> all) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("# epic.lks's ONE-TIME ENROLMENT VOUCHERS -- evote.lks question 76.\n");
        sb.append("# THE SECRETS ARE NOT HERE: this file holds H(code | secret), so a\n");
        sb.append("# voucher cannot be printed twice. The handout list is written once by\n");
        sb.append("# the act that minted it, and an organiser who loses it ISSUES NEW ONES.\n");
        sb.append("# code\tsecret_hash\tissued_on\tredeemed_on\n");
        for (Voucher v : all) {
            sb.append(String.join("\t", v.code(), v.hash(), v.issuedOn().toString(),
                    v.redeemedOn() == null ? "" : v.redeemedOn().toString())).append('\n');
        }
        Files.writeString(file(keyDir), sb.toString(), StandardCharsets.UTF_8);
    }

    /**
     * Mint a voucher for one code and return the SECRET -- the only time it
     * exists in this process. Refuses a code that already has one.
     */
    public static String issue(Path keyDir, String code, LocalDate day) throws IOException {
        if (of(keyDir, code) != null) {
            throw new IllegalArgumentException(code + " already has a voucher: refusing to"
                    + " mint a second, because two vouchers for one person is two people who"
                    + " could enrol as them. Revoking one is a deliberate act and not a side"
                    + " effect of running a script twice.");
        }
        Files.createDirectories(keyDir);
        String secret = mint();
        Path tsv = file(keyDir);
        if (!Files.exists(tsv)) {
            rewrite(keyDir, new ArrayList<>());
        }
        Files.writeString(tsv, String.join("\t", code, hash(code, secret), day.toString(), "")
                + "\n", StandardCharsets.UTF_8, StandardOpenOption.APPEND);
        return secret;
    }

    /** Why a redemption was refused, or ACCEPTED. */
    public enum Verdict { ACCEPTED, NO_VOUCHER, WRONG_SECRET, ALREADY_REDEEMED }

    /**
     * Spend the voucher for one code, if the secret is right and it is unspent.
     *
     * THE ORDER OF THE CHECKS IS THE DESIGN: *no voucher* and *wrong secret*
     * are different verdicts here because the caller is the ORGANISER'S OWN
     * PROGRAM and needs to tell a person who was never issued one from a person
     * who mistyped. That is the opposite of what a network service should say,
     * and the day a phone redeems against one, THAT service must collapse the
     * two -- distinguishing them over a wire is an oracle for which codes have
     * vouchers.
     */
    public static Verdict redeem(Path keyDir, String code, String typed, LocalDate day)
            throws IOException {
        Voucher v = of(keyDir, code);
        if (v == null) {
            return Verdict.NO_VOUCHER;
        }
        if (v.spent()) {
            return Verdict.ALREADY_REDEEMED;
        }
        // CONSTANT-TIME, because this is a comparison of a secret against
        // something somebody supplied -- the same reason the challenge
        // comparison is.
        if (!java.security.MessageDigest.isEqual(
                v.hash().getBytes(StandardCharsets.UTF_8),
                hash(code, typed).getBytes(StandardCharsets.UTF_8))) {
            return Verdict.WRONG_SECRET;
        }
        List<Voucher> all = new ArrayList<>(read(keyDir));
        all.replaceAll(each -> each.code().equals(code)
                ? new Voucher(each.code(), each.hash(), each.issuedOn(), day)
                : each);
        rewrite(keyDir, all);
        return Verdict.ACCEPTED;
    }
}
