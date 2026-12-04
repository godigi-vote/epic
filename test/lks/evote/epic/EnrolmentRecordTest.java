package lks.evote.epic;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.LocalDate;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;

/**
 * The enrolment record's format, checked against itself and against the file it
 * renders -- docs/THE-ENROLMENT-SYNC.md §4.
 *
 * WHAT THE NEGATIVES ARE FOR, and they are the reason this file is longer than
 * the positives: every one of them is a way a record could be accepted while
 * naming the wrong person, and the one that matters most is THE EDITED CLEAR
 * CODE. The signature covers `code_hash`, so a file whose clear `code` was
 * changed would verify under the key that signed it while telling the register
 * to mark somebody else -- which is why parse refuses it rather than trusting
 * the signature.
 */
public final class EnrolmentRecordTest {

    private static int checks;
    private static int failures;

    private static void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
        }
        System.out.println((condition ? "ok    " : "FAIL  ") + what);
    }

    private static final byte[] ELECTION = HexFormat.of().parseHex(
            "8eb0852651b1f4e752ada2f5b646d97474b93a6908e72596b8fea52e7c965e84");
    private static final byte[] OTHER = HexFormat.of().parseHex(
            "0000000000000000000000000000000000000000000000000000000000000001");
    private static final String CODE = "991218-23663";
    private static final LocalDate DAY = LocalDate.of(2026, 12, 4);

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("epic-test-");
        KeyPair authority = EnrolmentKeys.generate();
        KeyPair impostor = EnrolmentKeys.generate();

        byte[] signed = EnrolmentRecord.signedBytes(ELECTION, CODE, DAY);
        ok("the signed bytes are 74, which is the layout §4 declares", signed.length == 74);
        ok("and they begin 0x50 0x01 -- the domain tag and the version",
                signed[0] == 0x50 && signed[1] == 0x01);
        ok("the code is in them as a HASH and never in the clear, so the layout stays"
                + " fixed-width over an identifier that is text",
                Arrays.equals(Arrays.copyOfRange(signed, 34, 66),
                        EnrolmentRecord.codeHash(CODE)));
        // THE FIRST VERSION OF THIS ASSERTION WAS `... || signed.length == 74`,
        // which is a check that cannot fail -- the defect roles/publisher names
        // in its own words: a check that relies on a default is a check that
        // keeps passing. It decodes the eight bytes now.
        ok("and the day is eight bytes of DAYS since the epoch, not a timestamp",
                java.nio.ByteBuffer.wrap(signed, 66, 8).getLong() == DAY.toEpochDay()
                        && DAY.toEpochDay() == 20791L);

        // ---- the round trip -------------------------------------------------
        byte[] signature = EnrolmentRecord.sign(authority.getPrivate(), ELECTION, CODE, DAY);
        EnrolmentRecord record = new EnrolmentRecord(ELECTION, CODE, DAY,
                authority.getPublic(), signature);
        ok("a record verifies under the key that signed it", record.verify());
        ok("and under that key passed in by a recipient", record.verify(authority.getPublic()));
        ok("AND NOT UNDER ANOTHER KEY, which is what a provisioned key buys",
                !record.verify(impostor.getPublic()));

        Path file = work.resolve("enrolment.txt");
        Files.writeString(file, record.render("a test vector, not an enrolment"));
        EnrolmentRecord back = EnrolmentRecord.parse(file);
        ok("it survives render and parse: the code",
                back.code().equals(CODE));
        ok("the day", back.enrolledOn().equals(DAY));
        ok("the election", Arrays.equals(back.election(), ELECTION));
        ok("and the SIGNATURE STILL VERIFIES over bytes rebuilt from the file, which is the"
                + " only thing that makes a text format safe", back.verify());

        // ---- the negatives --------------------------------------------------
        Path edited = work.resolve("edited-code.txt");
        Files.writeString(edited, Files.readString(file)
                .replace("code                " + CODE, "code                990101-00000"));
        boolean refusedEdit = false;
        try {
            EnrolmentRecord.parse(edited);
        } catch (IllegalArgumentException e) {
            refusedEdit = e.getMessage().contains("different people");
        }
        ok("AN EDITED CLEAR CODE IS REFUSED BY PARSE, not by the signature: the signed hash"
                + " and the clear identifier are different people", refusedEdit);

        Path bentSignature = work.resolve("bent-signature.txt");
        String hex = HexFormat.of().formatHex(signature).toUpperCase(Locale.ROOT);
        String flipped = (hex.charAt(0) == '1' ? "2" : "1") + hex.substring(1);
        Files.writeString(bentSignature, Files.readString(file).replace(hex, flipped));
        ok("a flipped signature byte does not verify",
                !EnrolmentRecord.parse(bentSignature).verify());

        byte[] otherSig = EnrolmentRecord.sign(authority.getPrivate(), OTHER, CODE, DAY);
        EnrolmentRecord otherElection = new EnrolmentRecord(OTHER, CODE, DAY,
                authority.getPublic(), otherSig);
        ok("a record for another election verifies on its own and names that election, so a"
                + " recipient must compare it rather than trust it",
                otherElection.verify() && !Arrays.equals(otherElection.election(), ELECTION));

        boolean refusedWhitespace = false;
        try {
            new EnrolmentRecord(ELECTION, "99 1218", DAY, authority.getPublic(), signature);
        } catch (IllegalArgumentException e) {
            refusedWhitespace = true;
        }
        ok("a code with whitespace is refused, because it is a code this format could not"
                + " render and parse back", refusedWhitespace);

        boolean refusedShortElection = false;
        try {
            new EnrolmentRecord(new byte[31], CODE, DAY, authority.getPublic(), signature);
        } catch (IllegalArgumentException e) {
            refusedShortElection = true;
        }
        ok("and an election that is not 32 bytes is refused", refusedShortElection);

        Path missing = work.resolve("missing-field.txt");
        Files.writeString(missing, Files.readString(file).replaceAll("(?m)^enrolled_on.*\n", ""));
        boolean refusedMissing = false;
        try {
            EnrolmentRecord.parse(missing);
        } catch (IllegalArgumentException e) {
            refusedMissing = e.getMessage().contains("enrolled_on");
        }
        ok("a record missing a field is refused by name rather than defaulted",
                refusedMissing);

        ok("AND THE RENDERED FILE SAYS THE DEVICE KEY IS NOT IN IT, where a reader meets it",
                Files.readString(file).contains("THE DEVICE KEY IS NOT HERE"));

        System.out.println();
        System.out.println(checks + " checks, " + failures + " failures");
        System.exit(failures == 0 ? 0 : 1);
    }
}
