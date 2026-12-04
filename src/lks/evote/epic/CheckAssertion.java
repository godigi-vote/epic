package lks.evote.epic;

import java.nio.file.Path;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;

/**
 * VERIFY AN AUTHENTICATION ASSERTION, for the party about to act on one.
 *
 *   java -cp &lt;classes&gt; lks.evote.epic.CheckAssertion \
 *       &lt;assertion.txt&gt; &lt;electionHash&gt; [&lt;providerKey&gt;] [&lt;maxAgeSeconds&gt;] \
 *       [&lt;challengeHex&gt;]
 *
 * Exit status: 0 the assertion is acceptable, 1 it is not -- so a caller tells
 * the two apart without reading prose, which is the contract CheckEnrolment and
 * `witness/`'s two entry points already keep. (The class is named without its
 * package path in prose on purpose: tools/isolation.py reads a package name as a
 * DEPENDENCY, and this component has none -- the property that lets a service
 * fork it with `java -cp out/classes` and nothing else on the path.)
 *
 * ====================================================================
 * WHY A FORKED PROGRAM AND NOT A LIBRARY CALL
 * ====================================================================
 *
 * `roles/identity`'s web tier performs no cryptography and holds no key
 * (question 43, and question 50 moved the one signature it had into a Java
 * daemon). So it may move these bytes and may not judge them, and it forks this
 * exactly as roles/register/standin forks CheckEnrolment and roles/manifest
 * forks WindowChain.
 *
 * AND WHY NOT credential/daemon's IdentityDaemon, WHICH IS ALREADY A JVM. Two
 * reasons, the second of which is the one that decides it: a daemon that linked
 * this would make `epic.lks` a compile-time dependency of our own identity
 * role, which question 77's answer -- a sibling repository when it
 * authenticates a real person -- is going to move; and the daemon's whole job
 * is to hold OUR key, while this verifies THEIRS. THE COST IS A FORK PER
 * AUTHENTICATION, which is the rate roles/register/standin already pays per
 * enrolment, and THE-CAMPUS-RUN §2.2's prohibition is on a request making the
 * host fork WITHOUT BOUND -- the bound here is one voter, once. If that rate
 * turns out to matter it is measured and not guessed, and nothing in this
 * repository has measured it.
 *
 * ====================================================================
 * THE FIVE THINGS IT CHECKS, AND WHY FRESHNESS IS ONE OF THEM
 * ====================================================================
 *
 *   1. it verifies under the key it carries -- internal consistency, which
 *      proves nothing on its own;
 *   2. it is about THIS election, compared rather than trusted, which is why
 *      the election hash is an argument and not read out of the assertion;
 *   3. it verifies under the key THE RECIPIENT WAS PROVISIONED WITH, which is
 *      what makes it `epic.lks`'s word rather than somebody's. Given no key
 *      this program says so in a NOT CHECKED line and still exits 0 -- the
 *      stance CheckStatement takes, and the stance that cost this project an
 *      assertion that was false for a fortnight (docs/STATUS.md 2026-12-04). SO
 *      A DEPLOYMENT MUST PASS ONE, and roles/identity refuses to start without
 *      it;
 *   4. AND IT IS FRESH. For this artefact that is as much of the check as the
 *      signature: an assertion is a bearer statement about a person, so its
 *      life is the window in which an intercepted one is worth anything. Given
 *      no age this program says NOT CHECKED and exits 0 for the same reason as
 *      (3) -- a third party reading an assertion out of a file has no business
 *      being told what somebody else's session timeout was.
 *
 *   5. AND IT ANSWERS THE CHALLENGE THE CALLER MINTED -- version 2, question
 *      78, decided 2026-12-05. Given a challenge this compares it against the
 *      SIGNED one, in constant time; given none it says NOT CHECKED and exits 0
 *      for (3)'s reason, because a third party reading an assertion out of a
 *      file has no session and no nonce to compare with.
 *
 * WHAT IT STILL CANNOT CHECK, AND IT IS NOT A LIMIT OF THIS PROGRAM: WHETHER
 * THAT CHALLENGE HAS ALREADY BEEN SPENT. A nonce is worth nothing unless the
 * relying party REMEMBERS which ones it issued and spends them, and a forked
 * verifier holds nothing between invocations by construction. So the single-use
 * half lives where the memory is -- `roles/identity`'s signing daemon mints and
 * spends -- and this program checks only that the assertion answers the value
 * it was handed. A CALLER THAT PASSES A CHALLENGE IT DID NOT MINT, OR ONE IT
 * HAS ALREADY SPENT, GETS AN `accepted` VERDICT IT HAS NOT EARNED, and that is
 * the caller's half of the mechanism rather than a gap in this one.
 */
public final class CheckAssertion {

    private CheckAssertion() {
    }

    /**
     * HOW MUCH CLOCK DISAGREEMENT IS TOLERATED before an assertion from the
     * FUTURE is refused. It is a chosen value and not a measurement: nothing in
     * this repository has timed the two hosts' clocks against each other, and a
     * number with a measurement's authority behind it would be worse than a
     * number that says it is a default.
     */
    private static final Duration SKEW = Duration.ofSeconds(60);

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
            System.err.println("usage: CheckAssertion <assertion.txt> <electionHash>"
                    + " [<providerKeyBase64OrHex>] [<maxAgeSeconds>] [<challengeHex>]");
            System.exit(2);
        }
        Path file = Path.of(args[0]);
        byte[] election = HexFormat.of().parseHex(args[1].toLowerCase(Locale.ROOT));

        AuthAssertion assertion;
        try {
            assertion = AuthAssertion.parse(file);
        } catch (Exception e) {
            // NOT A REFUSED ASSERTION -- NOT AN ASSERTION. The caller needs to
            // tell a malformed delivery from a rejected one, and says so to
            // whoever sent it.
            System.out.println("verdict     unreadable");
            System.out.println("    FAIL " + file + " could not be read as an authentication"
                    + " assertion: " + e.getMessage());
            System.exit(1);
            return;
        }

        Instant now = Instant.now();
        System.out.println("code        " + assertion.code());
        System.out.println("code_hash   " + hex(EnrolmentRecord.codeHash(assertion.code())));
        System.out.println("challenge   " + hex(assertion.challenge()));
        System.out.println("asserted_at " + assertion.assertedAt());
        System.out.println("age_seconds " + assertion.age(now).toSeconds());
        System.out.println("election    " + hex(assertion.election()));

        ok("the assertion verifies under the key it carries", assertion.verify());
        ok("and it is about THIS election, so it cannot be replayed into another",
                Arrays.equals(assertion.election(), election));

        if (args.length > 2 && !args[2].isEmpty()) {
            // THE KEY IS MATERIAL AND NOT A PATH, which CheckEnrolment learned
            // the hard way on 2026-12-04: the first live delivery was refused
            // with "does not verify" when the truth was that the program had
            // been handed a base64 key where it wanted a file name. README
            // decision 38 puts a port, a path OR A PUBLIC KEY in an instance's
            // configuration file.
            PublicKey provisioned = EnrolmentRecord.publicKey(args[2]);
            ok("AND IT IS THE PROVIDER THIS RECIPIENT WAS PROVISIONED WITH, which is what"
                    + " makes it epic.lks's assertion rather than somebody's",
                    assertion.verify(provisioned));
        } else {
            System.out.println("    --   NOT CHECKED: no provider key was given, so"
                    + " `provider_key` is the assertion's own word and nothing here tests"
                    + " it. A DEPLOYMENT MUST PASS ONE -- FORMATS.md"
                    + " section 8.");
        }

        if (args.length > 3 && !args[3].isEmpty()) {
            long seconds = Long.parseLong(args[3]);
            if (seconds <= 0) {
                // A LIFETIME OF ZERO IS NOT A LIFETIME. An operator who meant
                // "accept nothing" has turned the provider off, which is what
                // an empty PROVIDER_KEY says; a zero here is far more likely to
                // be an unset variable that expanded to nothing.
                System.out.println("verdict     refused");
                System.out.println("    FAIL a maximum age of " + seconds + " seconds accepts"
                        + " no assertion at all, which is a configuration that cannot be"
                        + " meant: an instance that accepts none declares an empty"
                        + " PROVIDER_KEY instead");
                System.out.println((checks + 1) + " checks, " + (failures + 1) + " failures");
                System.exit(1);
                return;
            }
            Duration life = Duration.ofSeconds(seconds);
            ok("AND IT IS FRESH -- asserted within " + seconds + "s and not in the future,"
                    + " because an assertion's life is the window in which an intercepted"
                    + " one is worth anything", assertion.fresh(now, life, SKEW));
        } else {
            System.out.println("    --   NOT CHECKED: no maximum age was given, so this says"
                    + " nothing about whether the assertion is current. A DEPLOYMENT MUST"
                    + " PASS ONE.");
        }

        if (args.length > 4 && !args[4].isEmpty()) {
            byte[] minted = HexFormat.of().parseHex(args[4].toLowerCase(Locale.ROOT));
            ok("AND IT ANSWERS THE CHALLENGE THIS RECIPIENT MINTED, which is what makes it"
                    + " this SESSION's and not merely recent -- a replayed or relayed"
                    + " assertion answers somebody else's nonce",
                    assertion.answers(minted));
        } else {
            System.out.println("    --   NOT CHECKED: no challenge was given, so this says"
                    + " nothing about which session the assertion belongs to. A RELYING PARTY"
                    + " MUST PASS ONE, and must have MINTED it and must SPEND it -- this"
                    + " program holds nothing between invocations.");
        }

        System.out.println("verdict     " + (failures == 0 ? "accepted" : "refused"));
        if (failures == 0) {
            System.out.println("    THE PROVIDER'S WORD THAT THIS CODE AUTHENTICATED, and"
                    + " nothing about whether it may vote or how old anybody is. The roll"
                    + " answers the first and the provider's own store the second.");
            System.out.println("    AND NOT CHECKED HERE: whether that challenge was already"
                    + " spent. The memory for it is the relying party's, which is where"
                    + " question 78 put it -- a forked verifier holds nothing between"
                    + " invocations.");
        }
        System.out.println(checks + " checks, " + failures + " failures");
        System.exit(failures == 0 ? 0 : 1);
    }

    private static String hex(byte[] of) {
        return HexFormat.of().formatHex(of).toUpperCase(Locale.ROOT);
    }
}
