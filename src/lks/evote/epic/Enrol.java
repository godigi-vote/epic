package lks.evote.epic;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;
import java.time.LocalDate;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/**
 * ENROL ONE IDENTITY: `epic.lks` binds a device key to a code that is ALREADY
 * ON THE ROLL, and writes the signed mark the register will be handed.
 *
 *   java -cp &lt;classes&gt; lks.evote.epic.Enrol \
 *       &lt;keyDirectory&gt; &lt;electionHash&gt; &lt;code&gt; &lt;voucher&gt; &lt;out.txt&gt; \
 *       [&lt;enrolledOn&gt;]
 *
 * THE VOUCHER IS WHAT THE ORGANISER HANDED OVER IN PERSON -- evote.lks question
 * 76, decided 2026-12-05. It is bound to THIS code, it is single-use, and
 * without a valid unspent one this program enrols nobody. Vouchers says what
 * that buys and what the objection to it was.
 *
 * THE ORDER MATTERS AND IT IS THE DESIGN: the roll comes first, this enrols
 * somebody who is on it, and the register REFUSES a code it does not hold
 * (evote.lks's docs/THE-ENROLMENT-SYNC.md §2). So this program cannot create a voter, and
 * it does not check the roll either -- asking would make `epic.lks` a second
 * reader of the roll, and the register is the one party that answers *may this
 * person vote*. **It writes a mark and lets the register refuse it.**
 *
 * WHAT IT PRODUCES, in three places:
 *
 *   1. A DEVICE KEY, one per code, under &lt;keyDirectory&gt;/devices/. In the real
 *      thing this is generated inside StrongBox and cannot leave the phone;
 *      here it is a file, which is the simulation and is named as one.
 *   2. A LINE IN devices.tsv -- code, the device's public key, the day. This is
 *      `epic.lks`'s OWN record of who enrolled, and it is the one place the
 *      binding lives: §4 forbids the register from holding a device key, and
 *      this is why it does not have to.
 *   3. THE SIGNED RECORD, 74 bytes under an Ed25519 signature, rendered as text
 *      with the clear code beside the hash that was signed.
 *
 * AND A SECOND ENROLMENT OF ONE CODE IS REFUSED THREE TIMES NOW, which is the
 * arrangement this project prefers everywhere a mistake is irreversible: THE
 * VOUCHER IS ALREADY SPENT, the device key file already exists, and the relying
 * party's own `UPDATE ... WHERE enrolled_on IS NULL` changes no row. Three
 * refusals for one mistake, in three different parties' hands.
 *
 * `epic.lks` IDENTIFIES A PERSON IN OUR SCOPE -- question 76, answered
 * 2026-12-04. So what this binds is a person to a device, and the honesty line
 * travels with it: nothing here is eIDAS-qualified, and a stand-in identity is
 * not an identity.
 */
public final class Enrol {

    private Enrol() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 5) {
            System.err.println("usage: Enrol <keyDirectory> <electionHash> <code> <voucher>"
                    + " <out.txt> [<enrolledOn:YYYY-MM-DD>]");
            System.err.println("  the code must ALREADY BE ON THE ROLL -- this writes a mark,"
                    + " and the relying party refuses one its roll does not hold");
            System.err.println("  the voucher is the one-time code an organiser handed to that"
                    + " person IN PERSON (question 76). Mint them with IssueVouchers.");
            System.exit(2);
        }
        Path keyDir = Path.of(args[0]);
        byte[] election = HexFormat.of().parseHex(args[1].toLowerCase(Locale.ROOT));
        String code = args[2];
        String voucher = args[3];
        Path out = Path.of(args[4]);
        LocalDate enrolledOn = args.length > 5 && !args[5].isEmpty()
                ? LocalDate.parse(args[5])
                : LocalDate.now();

        if (!EnrolmentKeys.exists(keyDir, "enrolment")) {
            System.err.println("no enrolment authority key at " + keyDir
                    + "/enrolment.key -- run ./enrol.sh keys " + keyDir + " first, and"
                    + " provision its public half into the relying party's registry tier");
            System.exit(1);
        }
        KeyPair authority = EnrolmentKeys.read(keyDir, "enrolment");

        Path devices = keyDir.resolve("devices");
        if (EnrolmentKeys.exists(devices, code)) {
            // REFUSED, AND NOT OVERWRITTEN. A second enrolment of one code would
            // replace the device that holds an identity, and the person holding
            // the first device would stop being able to authenticate without
            // anybody deciding that.
            System.err.println(code + " has already enrolled a device on this installation:"
                    + " refusing to replace it. Revocation is not built"
                    + " (evote.lks's docs/THE-ENROLMENT-SYNC.md section 6), so there is"
                    + " nothing here that may"
                    + " take an identity off a device.");
            System.exit(1);
        }
        // THE VOUCHER IS SPENT BEFORE ANY KEY IS GENERATED, and the order is
        // the same argument the challenge's spend makes one layer up: a voucher
        // consumed only after the work succeeds is a voucher two runs can both
        // pass. What it costs is a burnt voucher when a later step fails, and
        // the organiser issues another -- which is a person walking back to a
        // desk, and is the right price for the alternative being two devices
        // enrolled on one handover.
        Vouchers.Verdict verdict = Vouchers.redeem(keyDir, code, voucher, enrolledOn);
        if (verdict != Vouchers.Verdict.ACCEPTED) {
            System.err.println(switch (verdict) {
                case NO_VOUCHER -> code + " has no voucher on this installation: nobody has"
                        + " handed that person anything, so there is nothing here that may"
                        + " enrol them. Mint one with IssueVouchers and hand it over IN"
                        + " PERSON (question 76).";
                case ALREADY_REDEEMED -> code + "'s voucher has already been redeemed. A"
                        + " second enrolment on one handover would be a second device"
                        + " holding that identity, and revocation is not built.";
                case WRONG_SECRET -> "that is not " + code + "'s voucher. The two verdicts are"
                        + " told apart HERE because the caller is the organiser's own"
                        + " program and has to distinguish somebody who was never issued one"
                        + " from somebody who mistyped -- a network service must not.";
                default -> "refused";
            });
            System.exit(1);
        }

        KeyPair device = EnrolmentKeys.generate();
        EnrolmentKeys.write(devices, code, device);

        // epic.lks's OWN record of the binding -- the only place it lives.
        Path tsv = keyDir.resolve("devices.tsv");
        if (!Files.exists(tsv)) {
            Files.writeString(tsv, "# epic.lks's enrolments. THE DEVICE KEY LIVES HERE AND\n"
                    + "# NOWHERE ELSE: FORMATS.md section 2 forbids the\n"
                    + "# register from holding one, and this is why it does not have to.\n"
                    + "# code\tdevice_public_key\tenrolled_on\n", StandardCharsets.UTF_8);
        }
        Files.writeString(tsv, String.join("\t", List.of(code,
                java.util.Base64.getEncoder().encodeToString(device.getPublic().getEncoded()),
                enrolledOn.toString())) + "\n",
                StandardCharsets.UTF_8, StandardOpenOption.APPEND);

        byte[] signature = EnrolmentRecord.sign(authority.getPrivate(), election, code,
                enrolledOn);
        EnrolmentRecord record = new EnrolmentRecord(election, code, enrolledOn,
                authority.getPublic(), signature);
        if (!record.verify()) {
            System.err.println("the record does not verify under the key that just signed it:"
                    + " refusing to write it");
            System.exit(1);
        }
        Files.writeString(out, record.render(
                "A MARK AND NOT A VOTER: the code below is already on the roll, and the\n"
                + "register refuses one that is not. Enrolment authorises AUTHENTICATION,\n"
                + "not eligibility (question 76, and THE-ENROLMENT-SYNC.md section 2).\n"
                + "THE DEVICE KEY IS A FILE HERE AND StrongBox IN THE REAL THING -- that\n"
                + "difference is the simulation, not a shortcut."));

        System.out.println("code          " + code);
        System.out.println("voucher       REDEEMED, and it is spent: a second enrolment on"
                + " one handover is refused");
        System.out.println("enrolled_on   " + enrolledOn);
        System.out.println("device_key    " + Base64Short(device.getPublic().getEncoded())
                + "  -- kept by epic.lks, never sent to the register");
        System.out.println("written       " + out);
        System.out.println("NOT YET A MARK: the register sets enrolled_on only if this"
                + " verifies AND the code is on its roll.");
    }

    private static String Base64Short(byte[] of) {
        String all = java.util.Base64.getEncoder().encodeToString(of);
        return all.length() <= 24 ? all : all.substring(0, 24) + "...";
    }
}
