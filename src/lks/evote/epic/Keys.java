package lks.evote.epic;

import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Base64;

/**
 * Create the enrolment authority's key, or print its public half.
 *
 *   java -cp &lt;classes&gt; lks.evote.epic.Keys &lt;keyDirectory&gt;
 *
 * ONE KEY PER INSTALLATION, AND IT REFUSES TO REPLACE ONE. A second enrolment
 * authority is a second identity provider: every record the first one signed
 * would stop verifying under the key the register holds, and an organiser would
 * discover that when a student could not authenticate. Retiring one is a
 * deliberate act and not a side effect of running a script twice.
 *
 * THE PUBLIC HALF IS PRINTED BY THE PROGRAM THAT HOLDS THE PRIVATE ONE, which
 * is publish/Close's rule for the commission: a public key is published by its
 * holder, or it is somebody's claim about a key. What a deployment does with it
 * is provision it as ENROLMENT_KEY -- docs/THE-ENROLMENT-SYNC.md §8.
 */
public final class Keys {

    private Keys() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage: Keys <keyDirectory>");
            System.exit(2);
        }
        Path keyDir = Path.of(args[0]);
        if (EnrolmentKeys.exists(keyDir, "enrolment")) {
            System.err.println("an enrolment authority key is already at " + keyDir
                    + "/enrolment.key: refusing to replace it, because every record signed"
                    + " with the first one would stop verifying under the key the register"
                    + " holds");
            System.exit(1);
        }
        KeyPair keys = EnrolmentKeys.generate();
        EnrolmentKeys.write(keyDir, "enrolment", keys);
        System.out.println("created " + keyDir + "/enrolment.key (0600) and enrolment.pub");
        System.out.println("the PUBLIC half, which roles/register/standin must be"
                + " PROVISIONED with as ENROLMENT_KEY:");
        System.out.println(Base64.getEncoder().encodeToString(keys.getPublic().getEncoded()));
        System.out.println("WHAT THIS IS NOT: an HSM, and not a qualified identity provider."
                + " Whoever can read that file can tell the register that somebody enrolled"
                + " -- and the register still refuses a code its roll does not hold, which is"
                + " the control that matters (THE-ENROLMENT-SYNC.md section 2).");
    }
}
