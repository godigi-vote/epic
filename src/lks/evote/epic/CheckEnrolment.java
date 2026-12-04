package lks.evote.epic;

import java.nio.file.Path;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;

/**
 * VERIFY AN ENROLMENT RECORD, for the party that is about to act on one.
 *
 *   java -cp &lt;classes&gt; lks.evote.epic.CheckEnrolment \
 *       &lt;record.txt&gt; &lt;electionHash&gt; [&lt;authority.pub&gt;]
 *
 * Exit status: 0 the record is acceptable, 1 it is not -- so a caller tells the
 * two apart without reading prose, which is the contract `witness/`'s own two
 * entry points already keep. (Named without their package path on purpose:
 * tools/isolation.py reads a package name as a DEPENDENCY, and this component
 * has none -- which is the property that lets a service fork it with
 * `java -cp out/classes` and nothing else on the path.)
 *
 * ====================================================================
 * WHY THIS PROGRAM EXISTS AT ALL
 * ====================================================================
 *
 * `roles/register/standin`'s own header says NO CRYPTOGRAPHY (question 43), so
 * it may not check an Ed25519 signature itself. It forks this, exactly as
 * roles/manifest forks WindowChain and roles/log forks CheckStatement: a Node
 * tier moves bytes and a Java program judges them.
 *
 * WHAT IT PRINTS IS WHAT THE CALLER MUST STORE, in one machine-readable line
 * per field, because the register is forbidden from parsing the record itself
 * -- the same division that made roles/manifest's `link` line necessary on
 * 2026-12-04.
 *
 * AND THE AUTHORITY KEY IS AN ARGUMENT, NOT A FIELD OF THE RECORD. A record
 * carries the key it was signed with, which proves only that it is internally
 * consistent; what matters is whether that key is THE ONE THE RECIPIENT WAS
 * PROVISIONED WITH. Given no key file, this program says so in a NOT CHECKED
 * line and still exits 0 -- the stance CheckStatement takes, and the stance
 * that cost this project an assertion that was false for a fortnight
 * (docs/STATUS.md, 2026-12-04). SO A DEPLOYMENT MUST PASS ONE, and the
 * register refuses to start without it.
 */
public final class CheckEnrolment {

    private CheckEnrolment() {
    }

    private static int checks;
    private static int failures;

    private static void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
        }
        System.out.println((condition ? "    ok   " : "    FAIL ") + what);
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: CheckEnrolment <record.txt> <electionHash>"
                    + " [<authorityKeyBase64OrHex>]");
            System.exit(2);
        }
        Path file = Path.of(args[0]);
        byte[] election = HexFormat.of().parseHex(args[1].toLowerCase(Locale.ROOT));

        EnrolmentRecord record;
        try {
            record = EnrolmentRecord.parse(file);
        } catch (Exception e) {
            // A FILE THAT DOES NOT PARSE IS NOT A REFUSED RECORD, it is not a
            // record -- and the caller needs to be able to tell a malformed
            // delivery from a rejected one.
            System.out.println("verdict     unreadable");
            System.out.println("    FAIL " + file + " could not be read as an enrolment"
                    + " record: " + e.getMessage());
            System.exit(1);
            return;
        }

        System.out.println("code        " + record.code());
        System.out.println("code_hash   " + hex(EnrolmentRecord.codeHash(record.code())));
        System.out.println("enrolled_on " + record.enrolledOn());
        System.out.println("election    " + hex(record.election()));

        ok("the record verifies under the key it carries", record.verify());
        ok("and it is about THIS election, so it cannot be replayed into another",
                Arrays.equals(record.election(), election));

        if (args.length > 2 && !args[2].isEmpty()) {
            // THE KEY IS MATERIAL AND NOT A PATH -- corrected 2026-12-04 by the
            // first live delivery, which this program refused with "does not
            // verify" when the truth was that it had been handed a base64 key
            // where it wanted a file name.
            //
            // THE CONFIGURATION IS WHY. README decision 38 puts a port, a path
            // or A PUBLIC KEY in an instance's file, and roles/witness already
            // passes COMMISSION_KEY to its daemon as base64 material. A
            // verifier that demanded a file would make every caller write one
            // out first, and the register has no business owning a key file it
            // did not create.
            PublicKey provisioned = EnrolmentRecord.publicKey(args[2]);
            ok("AND IT IS THE ENROLMENT AUTHORITY THIS RECIPIENT WAS PROVISIONED WITH, which"
                    + " is what makes it epic.lks's mark rather than somebody's",
                    record.verify(provisioned));
        } else {
            System.out.println("    --   NOT CHECKED: no authority key was given, so"
                    + " `authority_key` is the record's own word and nothing here tests it."
                    + " A DEPLOYMENT MUST PASS ONE -- evote.lks's docs/THE-ENROLMENT-SYNC.md"
                    + " section 8.");
        }

        System.out.println("verdict     " + (failures == 0 ? "accepted" : "refused"));
        if (failures == 0) {
            System.out.println("    A MARK ON A ROW THAT MUST ALREADY EXIST: this says the code"
                    + " above enrolled a device, and nothing about whether it may vote. The"
                    + " roll answers that.");
        }
        System.out.println(checks + " checks, " + failures + " failures");
        System.exit(failures == 0 ? 0 : 1);
    }

    private static String hex(byte[] of) {
        return HexFormat.of().formatHex(of).toUpperCase(Locale.ROOT);
    }
}
