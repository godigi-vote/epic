package lks.evote.epic;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;

/**
 * AUTHENTICATE ONE ENROLLED IDENTITY: the device proves possession to
 * `epic.lks`, and `epic.lks` writes the signed assertion a relying party will
 * verify -- FORMATS.md §3, and step 4 of
 * evote.lks's docs/THE-ENROLMENT-SYNC.md's flow. Built 2026-12-05.
 *
 *   java -cp &lt;classes&gt; lks.evote.epic.Authenticate \
 *       &lt;keyDirectory&gt; &lt;electionHash&gt; &lt;code&gt; &lt;out.txt&gt; [&lt;assertedAt&gt;]
 *
 * ====================================================================
 * WHAT IT REPLACES
 * ====================================================================
 *
 * Authentication was KNOWING THE CODE: `roles/identity` took a bare code, found
 * it in the provider's store and attested an age, so `campus/out/roll.tsv` was
 * a list of everybody's credentials and the rehearsal's own output said so.
 * After this it takes an assertion that cannot be produced without the device
 * key Enrol bound to that code.
 *
 * ====================================================================
 * THE TWO SIGNATURES, AND ONLY ONE OF THEM TRAVELS
 * ====================================================================
 *
 *   1. THE DEVICE SIGNS A DeviceProof with the key Enrol generated for this
 *      code, and this program VERIFIES IT AGAINST THE PUBLIC HALF RECORDED IN
 *      devices.tsv -- not against the file it just signed with, which would be
 *      a program agreeing with itself. The proof is then DISCARDED: §9 says the
 *      relying party must not verify a citizen's key, so nothing downstream is
 *      ever given one.
 *   2. `epic.lks` SIGNS THE AuthAssertion with its ASSERTION KEY -- a different
 *      key from the enrolment authority's, which Keys.java argues -- and that
 *      is the artefact that is handed over.
 *
 * TWO STEPS ON ONE LAPTOP, which is the simulation and is named as one: on a
 * phone the first signature happens inside StrongBox and the second happens on
 * the provider's server, and the two are separated by a network and a person
 * tapping a prompt. Here they are separated by nothing but this program, so
 * WHAT THIS PROVES IS THAT THE CODE PATH IS RIGHT and not that a person was
 * present. README.md says that where a reader meets it.
 *
 * AND IT REFUSES A CODE THAT HAS NOT ENROLLED, which is the ordering the whole
 * flow rests on: enrolment authorises authentication (question 76), so a code
 * with no recorded device gets no assertion -- and the register's roll is still
 * the only thing that answers whether that person may vote.
 */
public final class Authenticate {

    private Authenticate() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("usage: Authenticate <keyDirectory> <electionHash> <code>"
                    + " <out.txt> [<assertedAt:ISO-8601 instant>]");
            System.err.println("  the code must ALREADY HAVE ENROLLED a device here --"
                    + " enrolment authorises authentication (question 76)");
            System.exit(2);
        }
        Path keyDir = Path.of(args[0]);
        byte[] election = HexFormat.of().parseHex(args[1].toLowerCase(Locale.ROOT));
        String code = args[2];
        Path out = Path.of(args[3]);
        Instant assertedAt = args.length > 4 && !args[4].isEmpty()
                ? Instant.parse(args[4])
                : Instant.now();

        if (!EnrolmentKeys.exists(keyDir, "assertion")) {
            System.err.println("no assertion key at " + keyDir + "/assertion.key -- run"
                    + " ./enrol.sh keys " + keyDir + " first, and provision its public half"
                    + " into the relying party's identity tier as PROVIDER_KEY");
            System.exit(1);
        }
        KeyPair provider = EnrolmentKeys.read(keyDir, "assertion");

        // THE ENROLMENT IS CHECKED BEFORE ANYTHING IS SIGNED. A code with no
        // recorded device is not a bad assertion, it is NO assertion: writing
        // one and letting the relying party refuse it would put the ordering
        // the wrong way round and leave a file on disk claiming somebody
        // authenticated.
        PublicKey enrolled = Devices.recorded(keyDir, code);
        Path deviceKeyFile = keyDir.resolve("devices").resolve(code + ".key");
        if (enrolled == null) {
            System.err.println(code + " has not enrolled a device on this installation, so"
                    + " there is nothing here that may authenticate it. ENROLMENT AUTHORISES"
                    + " AUTHENTICATION (question 76): run ./enrol.sh one first, and the"
                    + " register must have MARKED it.");
            System.exit(1);
        }
        if (!Files.exists(deviceKeyFile)) {
            // RECORDED BUT NOT HELD. On a phone this is the ordinary case --
            // the key is in StrongBox and no file exists at all -- and here it
            // means the installation's own files disagree, which is worth
            // saying rather than reporting as a signature failure.
            System.err.println(code + " is recorded in " + Devices.file(keyDir) + " and its"
                    + " key file " + deviceKeyFile + " is missing: this installation's own"
                    + " records disagree, and nothing here may invent a device key.");
            System.exit(1);
        }
        PrivateKey deviceKey = EnrolmentKeys.readPrivate(deviceKeyFile);

        // (1) THE DEVICE'S PROOF, verified against the RECORDED binding.
        byte[] proof = DeviceProof.sign(deviceKey, election, code, assertedAt);
        if (!DeviceProof.verify(enrolled, election, code, assertedAt, proof)) {
            System.err.println("the device proof does not verify under the key"
                    + " " + Devices.file(keyDir) + " recorded for " + code + ": the key file"
                    + " beside it is NOT the device that enrolled, and no assertion will be"
                    + " written. Revocation is not built"
                    + " (evote.lks's docs/THE-ENROLMENT-SYNC.md section 6).");
            System.exit(1);
        }

        // (2) THE PROVIDER'S ASSERTION, and the proof above goes no further.
        byte[] signature = AuthAssertion.sign(provider.getPrivate(), election, code,
                assertedAt);
        AuthAssertion assertion = new AuthAssertion(election, code, assertedAt,
                provider.getPublic(), signature);
        if (!assertion.verify()) {
            throw new GeneralSecurityException("the assertion does not verify under the key"
                    + " that just signed it: refusing to write it");
        }
        Files.writeString(out, assertion.render(
                "THE PROVIDER'S WORD, NOT THE DEVICE'S. epic.lks checked the device's own\n"
                + "proof of possession against the binding it recorded at enrolment, and\n"
                + "that proof is NOT in this file: a relying party that verified a\n"
                + "citizen's key would be a relying party that had to hold one.\n"
                + "THE DEVICE IS SIMULATED HERE -- both signatures were made by one\n"
                + "program on one laptop, so this is evidence about code and not about a\n"
                + "person being present."));

        System.out.println("code          " + code);
        System.out.println("asserted_at   " + assertedAt);
        System.out.println("device_proof  verified against the key devices.tsv recorded,"
                + " and NOT written to the assertion");
        System.out.println("written       " + out);
        System.out.println("NOT AN ENTITLEMENT: this says the code above authenticated, and"
                + " nothing about whether it may vote. The register's roll answers that.");
    }
}
