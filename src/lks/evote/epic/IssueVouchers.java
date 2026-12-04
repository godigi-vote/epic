package lks.evote.epic;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;

/**
 * MINT ONE-TIME ENROLMENT VOUCHERS AND PRINT THE HANDOUT LIST, ONCE.
 *
 *   java -cp &lt;classes&gt; lks.evote.epic.IssueVouchers \
 *       &lt;keyDirectory&gt; &lt;handout.txt&gt; &lt;code&gt;...
 *   java -cp &lt;classes&gt; lks.evote.epic.IssueVouchers \
 *       &lt;keyDirectory&gt; &lt;handout.txt&gt; --roll &lt;roll.tsv&gt; &lt;n&gt;
 *
 * evote.lks question 76: the roll authorises and an in-person one-time code
 * carries the handover. Each voucher is BOUND TO ONE ROLL CODE, because one
 * redeemable for any code would enrol as whoever the thief names.
 *
 * ====================================================================
 * THE HANDOUT FILE IS A LIST OF BEARER SECRETS AND SAYS SO
 * ====================================================================
 *
 * It is the only place the secrets exist: `vouchers.tsv` keeps hashes, so this
 * program cannot print them again and an organiser who loses this file issues
 * NEW vouchers rather than recovering old ones. The file says, in its own first
 * lines, that it must be distributed and destroyed -- a list of bearer secrets
 * with no warning on it is a list somebody leaves in a shared folder.
 *
 * 0600, like a private key, and for the same reason: whoever can read it can
 * enrol as any person on it.
 *
 * AND IT PRINTS NOTHING TO THE TERMINAL BUT A COUNT. A voucher on a screen is a
 * voucher in a scrollback buffer and in whatever captured the output -- which
 * for a harness is a log file somebody commits.
 */
public final class IssueVouchers {

    private IssueVouchers() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: IssueVouchers <keyDirectory> <handout.txt> <code>...");
            System.err.println("   or: IssueVouchers <keyDirectory> <handout.txt> --roll"
                    + " <roll.tsv> <n>");
            System.exit(2);
        }
        Path keyDir = Path.of(args[0]);
        Path handout = Path.of(args[1]);

        List<String> codes = new ArrayList<>();
        if (args[2].equals("--roll")) {
            if (args.length < 5) {
                System.err.println("--roll takes a TSV and a count");
                System.exit(2);
            }
            int n = Integer.parseInt(args[4]);
            // THE ROLL IS READ AND NEVER WRITTEN, which is the same rule Enrol
            // keeps: `epic.lks` is not a second holder of it. The grammar is
            // campus/out/roll.tsv's -- a V row, eligible yes, the code third.
            for (String line : Files.readString(Path.of(args[3]), StandardCharsets.UTF_8)
                    .split("\n")) {
                String[] f = line.split("\t");
                if (f.length > 4 && f[0].equals("V") && f[4].equals("yes")) {
                    codes.add(f[2]);
                    if (codes.size() == n) {
                        break;
                    }
                }
            }
        } else {
            for (int i = 2; i < args.length; i++) {
                codes.add(args[i]);
            }
        }
        if (codes.isEmpty()) {
            System.err.println("no codes: nothing to issue");
            System.exit(1);
        }

        LocalDate day = LocalDate.now();
        StringBuilder sheet = new StringBuilder();
        sheet.append("# ONE-TIME ENROLMENT VOUCHERS -- epic.lks, issued ").append(day)
                .append(".\n");
        sheet.append("# \n");
        sheet.append("# EVERY LINE BELOW IS A BEARER SECRET. Whoever holds one enrols as the\n");
        sheet.append("# person it names, once -- so hand each one to that person, IN PERSON,\n");
        sheet.append("# and DESTROY THIS FILE afterwards. It cannot be printed again: the\n");
        sheet.append("# store beside it keeps only H(code | secret).\n");
        sheet.append("# \n");
        sheet.append("# A voucher authorises an ENROLMENT and nothing else. It does not make\n");
        sheet.append("# anybody eligible: the roll's holder refuses a code it does not hold,\n");
        sheet.append("# whatever voucher came with it.\n");
        sheet.append("# \n");
        sheet.append("# code\tvoucher\n");

        int issued = 0;
        int already = 0;
        for (String code : codes) {
            try {
                String secret = Vouchers.issue(keyDir, code, day);
                sheet.append(code).append('\t').append(secret).append('\n');
                issued++;
            } catch (IllegalArgumentException e) {
                // A SECOND RUN OVER THE SAME ROLL IS NOT AN ERROR AND NOT A
                // RE-ISSUE: it skips, and says how many it skipped. Minting a
                // second voucher for one person would be two people who could
                // enrol as them.
                already++;
            }
        }
        Files.writeString(handout, sheet.toString(), StandardCharsets.UTF_8);
        try {
            Files.setPosixFilePermissions(handout, java.util.Set.of(
                    java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                    java.nio.file.attribute.PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException e) {
            System.err.println("WARNING: " + handout + " could not be set to 0600, so a list"
                    + " of bearer secrets is readable by whoever can read the directory");
        }

        System.out.println("issued   " + issued + " voucher(s)");
        if (already > 0) {
            System.out.println("skipped  " + already + " code(s) that already had one --"
                    + " NOT re-issued, because two vouchers for one person is two people who"
                    + " could enrol as them");
        }
        System.out.println("handout  " + handout + " (0600) -- A LIST OF BEARER SECRETS."
                + " Distribute in person and destroy it; it cannot be printed again.");
        System.out.println("store    " + Vouchers.file(keyDir) + " -- hashes only");
    }
}
