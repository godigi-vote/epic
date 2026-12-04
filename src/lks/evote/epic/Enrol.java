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
 *       &lt;keyDirectory&gt; &lt;electionHash&gt; &lt;code&gt; &lt;out.txt&gt; [&lt;enrolledOn&gt;]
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
 * AND A SECOND ENROLMENT OF ONE CODE IS REFUSED HERE TOO, before the register
 * ever sees it: the device key file already exists, and overwriting it would
 * silently replace the device that holds an identity. The register refuses it
 * as well (§6's `UPDATE ... WHERE enrolled_on IS NULL`), which is two refusals
 * for one mistake -- the arrangement this project prefers everywhere a mistake
 * is irreversible.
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
        if (args.length < 4) {
            System.err.println("usage: Enrol <keyDirectory> <electionHash> <code> <out.txt>"
                    + " [<enrolledOn:YYYY-MM-DD>]");
            System.err.println("  the code must ALREADY BE ON THE ROLL -- this writes a mark,"
                    + " and the relying party refuses one its roll does not hold");
            System.exit(2);
        }
        Path keyDir = Path.of(args[0]);
        byte[] election = HexFormat.of().parseHex(args[1].toLowerCase(Locale.ROOT));
        String code = args[2];
        Path out = Path.of(args[3]);
        LocalDate enrolledOn = args.length > 4 && !args[4].isEmpty()
                ? LocalDate.parse(args[4])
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
