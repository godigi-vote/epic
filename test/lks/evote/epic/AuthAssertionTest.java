package lks.evote.epic;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

/**
 * The authentication assertion's format and the device proof under it, checked
 * against themselves and against the file one renders --
 * FORMATS.md §3 and §4.
 *
 * WHAT THE NEGATIVES ARE FOR. Every one of them is a way a relying party could
 * be told that the wrong person authenticated, or that somebody authenticated
 * when nobody did. Three matter most and each has its own case below:
 *
 *   - AN EDITED CLEAR CODE. The signature covers `code_hash`, so a file whose
 *     clear `code` was changed verifies under the key that signed it while
 *     naming somebody else.
 *   - A DEVICE KEY THAT IS NOT THE ENROLLED ONE. The proof must be checked
 *     against the public half devices.tsv RECORDED, never against the key it
 *     was signed with -- a program agreeing with itself.
 *   - A STALE ASSERTION. Freshness is as much of the check as the signature,
 *     because an assertion is a bearer statement about a person.
 */
public final class AuthAssertionTest {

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
    // A MOMENT WITH AWKWARD MILLISECONDS ON PURPOSE: Instant.toString() drops a
    // zero fraction and keeps a non-zero one, and the signature is over the
    // millisecond value -- so a renderer that lost sub-second precision would
    // produce a file that does not verify, and this is the case that notices.
    private static final Instant WHEN = Instant.parse("2026-12-05T09:14:02.037Z");
    // THE RECIPIENT'S CHALLENGE, and a second one that is not it. Fixed rather
    // than random, because a test whose inputs change cannot be compared with
    // its own last run -- the reason record/ fixes a seed.
    private static final byte[] CHALLENGE = HexFormat.of().parseHex(
            "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff");
    private static final byte[] ELSEWHERE = HexFormat.of().parseHex(
            "ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211ff");

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("epic-assert-test-");
        KeyPair provider = EnrolmentKeys.generate();
        KeyPair impostor = EnrolmentKeys.generate();
        KeyPair device = EnrolmentKeys.generate();
        KeyPair otherDevice = EnrolmentKeys.generate();

        // ---- the signed bytes ----------------------------------------------
        byte[] signed = AuthAssertion.signedBytes(ELECTION, CODE, CHALLENGE, WHEN);
        ok("the signed bytes are 106, which is the layout FORMATS.md §3 declares",
                signed.length == 106);
        ok("and they begin 0x51 0x02 -- the domain tag and VERSION 2, which is the challenge",
                signed[0] == 0x51 && signed[1] == 0x02);
        ok("AND THE TAG IS NOT AN ENROLMENT RECORD'S, so an artefact for one recipient"
                + " cannot be presented to the other", signed[0] != EnrolmentRecord.TAG);
        ok("the code is in them as a HASH and never in the clear",
                Arrays.equals(Arrays.copyOfRange(signed, 34, 66),
                        EnrolmentRecord.codeHash(CODE)));
        ok("THE CHALLENGE IS IN THEM, 32 bytes at offset 66 -- the one field whose value"
                + " must come from the party being convinced",
                Arrays.equals(Arrays.copyOfRange(signed, 66, 98), CHALLENGE));
        ok("and the moment is eight bytes of MILLISECONDS since the epoch -- a day cannot"
                + " express freshness, which is this artefact's whole value",
                java.nio.ByteBuffer.wrap(signed, 98, 8).getLong() == WHEN.toEpochMilli());

        // ---- the round trip -------------------------------------------------
        byte[] signature = AuthAssertion.sign(provider.getPrivate(), ELECTION, CODE,
                CHALLENGE, WHEN);
        AuthAssertion assertion = new AuthAssertion(ELECTION, CODE, CHALLENGE, WHEN,
                provider.getPublic(), signature);
        Path file = work.resolve("assertion.txt");
        Files.writeString(file, assertion.render(null));
        AuthAssertion read = AuthAssertion.parse(file);

        ok("a rendered assertion parses back to the same moment, to the millisecond",
                read.assertedAt().equals(WHEN));
        ok("and the challenge survives render and parse, byte for byte",
                Arrays.equals(read.challenge(), CHALLENGE));
        ok("and the parsed assertion verifies under the provider's key",
                read.verify(provider.getPublic()));
        ok("and the bytes it reconstructs are the bytes that were signed",
                Arrays.equals(read.signedBytes(), signed));
        ok("it does NOT verify under anybody else's key, which is the whole of what a"
                + " provisioned key is for", !read.verify(impostor.getPublic()));

        // ---- the edited clear code ------------------------------------------
        Path edited = work.resolve("edited.txt");
        Files.writeString(edited, Files.readString(file)
                .replace("code               " + CODE, "code               990101-00000"));
        boolean refusedEdit = false;
        try {
            AuthAssertion.parse(edited);
        } catch (IllegalArgumentException e) {
            refusedEdit = e.getMessage().contains("different people");
        }
        ok("AN EDITED CLEAR CODE IS REFUSED BY parse RATHER THAN TRUSTED: the signature"
                + " covers the hash, so it would otherwise verify while naming somebody else",
                refusedEdit);

        // ---- THE CHALLENGE, which is what version 2 is for --------------------
        ok("AN ASSERTION ANSWERS THE CHALLENGE IT WAS MADE FOR", read.answers(CHALLENGE));
        ok("AND IT DOES NOT ANSWER ANOTHER SESSION'S -- which is the whole of replay and"
                + " relay protection: an intercepted assertion fits the session it was"
                + " intercepted from and no other", !read.answers(ELSEWHERE));
        ok("and a null challenge is not an answer rather than a crash", !read.answers(null));

        AuthAssertion other = new AuthAssertion(ELECTION, CODE, ELSEWHERE, WHEN,
                provider.getPublic(),
                AuthAssertion.sign(provider.getPrivate(), ELECTION, CODE, ELSEWHERE, WHEN));
        ok("AN ASSERTION FOR ANOTHER CHALLENGE VERIFIES ON ITS OWN, so a recipient must"
                + " COMPARE the challenge rather than trust that one is present -- exactly"
                + " the stance the election hash already needed",
                other.verify(provider.getPublic()) && !other.answers(CHALLENGE));

        Path edited2 = work.resolve("swapped-challenge.txt");
        Files.writeString(edited2, Files.readString(file)
                .replace(HexFormat.of().formatHex(CHALLENGE).toUpperCase(java.util.Locale.ROOT),
                         HexFormat.of().formatHex(ELSEWHERE).toUpperCase(java.util.Locale.ROOT)));
        ok("AND A CHALLENGE EDITED IN THE FILE BREAKS THE SIGNATURE, because it is SIGNED"
                + " rather than carried beside a hash of itself",
                !AuthAssertion.parse(edited2).verify(provider.getPublic()));

        boolean refusedShortChallenge = false;
        try {
            new AuthAssertion(ELECTION, CODE, new byte[8], WHEN, provider.getPublic(),
                    signature);
        } catch (IllegalArgumentException e) {
            refusedShortChallenge = e.getMessage().contains("32");
        }
        ok("a challenge that is not 32 bytes is refused by name, because a truncated one is"
                + " overwhelmingly a caller that lost a variable", refusedShortChallenge);

        // ---- another election -----------------------------------------------
        AuthAssertion elsewhere = new AuthAssertion(OTHER, CODE, CHALLENGE, WHEN,
                provider.getPublic(),
                AuthAssertion.sign(provider.getPrivate(), OTHER, CODE, CHALLENGE, WHEN));
        ok("an assertion for another election verifies on its own, so a recipient must"
                + " COMPARE the election rather than trust the field",
                elsewhere.verify(provider.getPublic())
                        && !Arrays.equals(elsewhere.election(), ELECTION));

        // ---- freshness, both sides ------------------------------------------
        Duration life = Duration.ofSeconds(120);
        Duration skew = Duration.ofSeconds(60);
        ok("an assertion is fresh at the moment it was made",
                assertion.fresh(WHEN, life, skew));
        ok("and it is still fresh one second inside its life",
                assertion.fresh(WHEN.plus(life).minusSeconds(1), life, skew));
        ok("A STALE ASSERTION IS REFUSED -- one second past its life",
                !assertion.fresh(WHEN.plus(life).plusSeconds(1), life, skew));
        ok("AND SO IS ONE FROM THE FUTURE beyond the tolerated skew, which is the only"
                + " evidence a recipient gets that the two clocks disagree",
                !assertion.fresh(WHEN.minus(skew).minusSeconds(1), life, skew));
        ok("while a clock disagreeing by less than the skew is tolerated rather than"
                + " reported as an attack", assertion.fresh(WHEN.minusSeconds(30), life, skew));

        // ---- the device proof, against the RECORDED binding ------------------
        byte[] proof = DeviceProof.sign(device.getPrivate(), ELECTION, CODE, CHALLENGE, WHEN);
        ok("a device proof verifies against the public half that was recorded",
                DeviceProof.verify(device.getPublic(), ELECTION, CODE, CHALLENGE, WHEN, proof));
        ok("A PROOF FROM A DEVICE THAT IS NOT THE ENROLLED ONE IS REFUSED, which is why"
                + " Authenticate checks devices.tsv and not the key file beside it",
                !DeviceProof.verify(otherDevice.getPublic(), ELECTION, CODE, CHALLENGE, WHEN,
                        proof));
        ok("AND THE DEVICE SIGNS OVER THE RELYING PARTY'S CHALLENGE TOO: a proof made for"
                + " one nonce does not verify for another, so epic.lks cannot answer a"
                + " challenge the device never saw",
                !DeviceProof.verify(device.getPublic(), ELECTION, CODE, ELSEWHERE, WHEN,
                        proof));
        ok("and a proof's tag is neither an assertion's nor a record's, so one party's"
                + " statement cannot be read as another's",
                DeviceProof.signedBytes(ELECTION, CODE, CHALLENGE, WHEN)[0] == 0x52);
        ok("A DEVICE PROOF DOES NOT VERIFY AS AN ASSERTION even under the same key and the"
                + " same challenge -- the domain tag is the separation that does not depend"
                + " on key hygiene",
                !new AuthAssertion(ELECTION, CODE, CHALLENGE, WHEN, device.getPublic(),
                        DeviceProof.sign(device.getPrivate(), ELECTION, CODE, CHALLENGE,
                                WHEN)).verify());

        // ---- the recorded binding, read back --------------------------------
        Path keyDir = work.resolve("keys");
        Files.createDirectories(keyDir);
        Files.writeString(Devices.file(keyDir), "# code\tdevice_public_key\tenrolled_on\n"
                + CODE + "\t" + Base64.getEncoder().encodeToString(
                        device.getPublic().getEncoded()) + "\t2026-12-05\n");
        ok("the recorded binding reads back as the device's own key",
                device.getPublic().equals(Devices.recorded(keyDir, CODE)));
        ok("a code that has not enrolled reads back as nothing, and not as an error",
                Devices.recorded(keyDir, "990101-00000") == null);

        Files.writeString(Devices.file(keyDir), Files.readString(Devices.file(keyDir))
                + CODE + "\t" + Base64.getEncoder().encodeToString(
                        otherDevice.getPublic().getEncoded()) + "\t2026-12-05\n");
        boolean refusedTwice = false;
        try {
            Devices.recorded(keyDir, CODE);
        } catch (IllegalArgumentException e) {
            refusedTwice = e.getMessage().contains("recorded 2 times");
        }
        ok("A CODE RECORDED TWICE IS A REFUSAL AND NOT A LAST-ONE-WINS: nothing here can"
                + " tell which device the person holds", refusedTwice);

        // ---- the shape rules -------------------------------------------------
        boolean refusedWhitespace = false;
        try {
            new AuthAssertion(ELECTION, "9912 18", CHALLENGE, WHEN, provider.getPublic(),
                    signature);
        } catch (IllegalArgumentException e) {
            refusedWhitespace = true;
        }
        ok("a code with whitespace is refused, because it is a code this format could not"
                + " render and parse back", refusedWhitespace);

        Path missing = work.resolve("missing-field.txt");
        Files.writeString(missing,
                Files.readString(file).replaceAll("(?m)^asserted_at.*\n", ""));
        boolean refusedMissing = false;
        try {
            AuthAssertion.parse(missing);
        } catch (IllegalArgumentException e) {
            refusedMissing = e.getMessage().contains("asserted_at");
        }
        ok("an assertion missing a field is refused by name rather than defaulted",
                refusedMissing);

        Path wrongVersion = work.resolve("version.txt");
        Files.writeString(wrongVersion,
                Files.readString(file).replace("auth_assertion     2", "auth_assertion     1"));
        boolean refusedVersion = false;
        try {
            AuthAssertion.parse(wrongVersion);
        } catch (IllegalArgumentException e) {
            refusedVersion = e.getMessage().contains("knows version 2");
        }
        ok("AND A VERSION 1 ASSERTION IS REFUSED BY NAME -- it had no challenge, so it was"
                + " fresh and not single-use, and accepting one would be the weak path left"
                + " open while the format said otherwise", refusedVersion);

        ok("AND THE RENDERED FILE SAYS THE DEVICE'S PROOF IS NOT IN IT, where a reader"
                + " meets it", Files.readString(file).contains("NOT HERE AND NEVER TRAVELS")
                        || Files.readString(file).contains("IS NOT HERE AND NEVER TRAVELS"));

        System.out.println();
        System.out.println(checks + " checks, " + failures + " failures");
        System.exit(failures == 0 ? 0 : 1);
    }
}
