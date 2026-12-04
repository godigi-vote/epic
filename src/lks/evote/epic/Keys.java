package lks.evote.epic;

import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Base64;

/**
 * Create `epic.lks`'s TWO keys, or print their public halves.
 *
 *   java -cp &lt;classes&gt; lks.evote.epic.Keys &lt;keyDirectory&gt;
 *
 * ====================================================================
 * TWO KEYS AND TWO RECIPIENTS -- 2026-12-05
 * ====================================================================
 *
 *   enrolment.key  signs an ENROLMENT RECORD, and roles/register/standin is
 *                  provisioned with its public half as ENROLMENT_KEY. It says
 *                  *this code has enrolled a device*, once, to the roll holder.
 *   assertion.key  signs an AUTHENTICATION ASSERTION, and roles/identity is
 *                  provisioned with its public half as PROVIDER_KEY. It says
 *                  *this code authenticated, for this election*, per session.
 *
 * WHY NOT ONE KEY. The domain tags already differ (0x50 and 0x51), so one key
 * could not produce an artefact that the wrong recipient accepted. The reason
 * is the OTHER direction: two recipients hold two values out of band, so
 * retiring the enrolment authority does not silently invalidate every
 * authentication, and an operator who rotates one does not discover the
 * coupling when a student cannot log in. A separation that depends on every
 * future reader checking a tag is a separation one commit can lose.
 *
 * WHAT THIS IS NOT: a ceremony. publish/close.sh makes the COMMISSION's key
 * with keytool, by a human act, on a machine that is none of the services,
 * because a key a program can create for itself is a key that can close an
 * election for itself. Neither key here can do anything of that kind --
 * EnrolmentKeys says so in full -- and what makes them trustworthy is not how
 * they were made but that the recipients were given the public halves out of
 * band.
 *
 * AND IT REFUSES TO REPLACE EITHER. Each is created only if absent, so running
 * this twice is not a quiet re-key: every artefact signed with the first one
 * would stop verifying under the value a recipient holds, and an organiser
 * would discover that when a student could not authenticate. Retiring a key is
 * a deliberate act and not a side effect of running a script again.
 */
public final class Keys {

    private Keys() {
    }

    /** The two keys, in the order a reader meets them in the flow. */
    private static final String[] NAMES = {"enrolment", "assertion"};

    private static final String[] PROVISION_AS = {
        "evote.lks's roles/register/standin, as ENROLMENT_KEY",
        "evote.lks's roles/identity,          as PROVIDER_KEY",
    };

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage: Keys <keyDirectory>");
            System.exit(2);
        }
        Path keyDir = Path.of(args[0]);

        int created = 0;
        for (int i = 0; i < NAMES.length; i++) {
            String name = NAMES[i];
            if (EnrolmentKeys.exists(keyDir, name)) {
                // NOT AN ERROR WHEN THE OTHER ONE IS MISSING, which is the
                // whole reason this loop exists: the assertion key was added
                // on 2026-12-05 to installations that already had an enrolment
                // key, and a program that refused outright would have left
                // them unable to authenticate anybody without deleting the key
                // every delivered record verifies under.
                System.out.println("kept    " + keyDir + "/" + name + ".key, which already"
                        + " exists -- refusing to replace it, because every artefact signed"
                        + " with the first one would stop verifying under the value its"
                        + " recipient holds");
                continue;
            }
            KeyPair keys = EnrolmentKeys.generate();
            EnrolmentKeys.write(keyDir, name, keys);
            created++;
            System.out.println("created " + keyDir + "/" + name + ".key (0600) and "
                    + name + ".pub");
        }

        System.out.println();
        System.out.println("THE PUBLIC HALVES, which each recipient must be PROVISIONED with"
                + " out of band -- FORMATS.md section 1:");
        for (int i = 0; i < NAMES.length; i++) {
            KeyPair keys = EnrolmentKeys.read(keyDir, NAMES[i]);
            System.out.println();
            System.out.println(NAMES[i] + " -> " + PROVISION_AS[i]);
            System.out.println(Base64.getEncoder().encodeToString(keys.getPublic().getEncoded()));
        }
        System.out.println();
        System.out.println("WHAT THIS IS NOT: an HSM, and not a qualified identity provider."
                + " Whoever can read those files can tell the register that somebody enrolled"
                + " and tell roles/identity that somebody authenticated -- and the register"
                + " still refuses a code its roll does not hold, which is the control that"
                + " matters (THE-ENROLMENT-SYNC.md section 2).");
        if (created == 0) {
            System.out.println();
            System.out.println("nothing was created: both keys were already here.");
        }
    }
}
