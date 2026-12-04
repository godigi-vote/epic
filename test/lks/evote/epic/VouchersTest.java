package lks.evote.epic;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.HashSet;
import java.util.Set;

/**
 * The one-time enrolment voucher -- evote.lks question 76, decided 2026-12-05.
 *
 * WHAT THE NEGATIVES ARE FOR. A voucher is a BEARER SECRET, which is what the
 * objection to it said, so every way one could do more than it should is a case
 * here: redeemed twice, redeemed for the wrong person, minted twice for one
 * person, or guessed. The one that matters most is THE BINDING -- a voucher
 * redeemable for any code would enrol as whoever the thief names, which is
 * strictly worse than the risk the answer accepted.
 */
public final class VouchersTest {

    private static int checks;
    private static int failures;

    private static void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
        }
        System.out.println((condition ? "ok    " : "FAIL  ") + what);
    }

    private static final String ALICE = "991218-23663";
    private static final String BORIS = "990425-30865";
    private static final LocalDate DAY = LocalDate.of(2026, 12, 5);

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("epic-voucher-test-");

        // ---- the secret's shape, which a person has to read aloud -----------
        String secret = Vouchers.mint();
        ok("a voucher is 12 base32 characters in groups of four, because a person reads it"
                + " off paper and another types it in", secret.matches("[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}"));
        ok("AND IT CONTAINS NO I, L, O OR U -- Crockford's alphabet, because those are the"
                + " characters that get transcribed wrongly",
                !secret.replace("-", "").matches(".*[ILOU].*"));

        Set<String> minted = new HashSet<>();
        for (int i = 0; i < 500; i++) {
            minted.add(Vouchers.mint());
        }
        ok("500 vouchers are 500 different values, which is what SecureRandom is for: a"
                + " predictable voucher is one that can be redeemed before its owner arrives",
                minted.size() == 500);

        // ---- normalisation IS part of the secret's definition ---------------
        ok("a voucher typed in lower case with spaces is the same voucher",
                Vouchers.hash(ALICE, secret)
                        .equals(Vouchers.hash(ALICE, secret.toLowerCase(java.util.Locale.ROOT)
                                .replace('-', ' '))));
        ok("and O is zero, I and L are one -- the transcription mistakes that survive the"
                + " alphabet", Vouchers.normalise("O1IL").equals("0111"));

        // ---- THE BINDING, which is the part that is not optional ------------
        ok("THE HASH IS BOUND TO THE CODE: one secret is a different voucher for a different"
                + " person, so a leaked store is not one search against every entry",
                !Vouchers.hash(ALICE, secret).equals(Vouchers.hash(BORIS, secret)));

        // ---- issue, and the store holds no secret ---------------------------
        Path keys = work.resolve("keys");
        String a = Vouchers.issue(keys, ALICE, DAY);
        String b = Vouchers.issue(keys, BORIS, DAY);
        String store = Files.readString(Vouchers.file(keys));
        ok("the store names both codes", store.contains(ALICE) && store.contains(BORIS));
        ok("AND NEITHER SECRET IS IN IT, so this cannot print a voucher twice -- a list that"
                + " can be reprinted is a list that can be handed over twice",
                !store.contains(a) && !store.contains(b)
                        && !store.contains(Vouchers.normalise(a)));
        ok("and it says so where a reader of the file meets it",
                store.contains("THE SECRETS ARE NOT HERE"));
        ok("two codes get two different vouchers", !a.equals(b));

        boolean refusedSecond = false;
        try {
            Vouchers.issue(keys, ALICE, DAY);
        } catch (IllegalArgumentException e) {
            refusedSecond = e.getMessage().contains("already has a voucher");
        }
        ok("A SECOND VOUCHER FOR ONE PERSON IS REFUSED: two vouchers is two people who could"
                + " enrol as them", refusedSecond);

        // ---- redemption, and every refusal ---------------------------------
        ok("a code with no voucher is NO_VOUCHER and not a wrong secret",
                Vouchers.redeem(keys, "990101-00000", a, DAY) == Vouchers.Verdict.NO_VOUCHER);
        ok("ANOTHER PERSON'S VOUCHER IS REFUSED FOR THIS CODE, which is the binding doing"
                + " the work: a stolen voucher enrols as THAT voter or as nobody",
                Vouchers.redeem(keys, ALICE, b, DAY) == Vouchers.Verdict.WRONG_SECRET);
        ok("a mistyped voucher is WRONG_SECRET",
                Vouchers.redeem(keys, ALICE, "0000-0000-0000", DAY)
                        == Vouchers.Verdict.WRONG_SECRET);
        ok("and none of those refusals spent anything",
                Vouchers.of(keys, ALICE).spent() == false);

        ok("the right voucher is ACCEPTED",
                Vouchers.redeem(keys, ALICE, a, DAY) == Vouchers.Verdict.ACCEPTED);
        ok("AND IT IS SPENT: the same voucher again is ALREADY_REDEEMED, which is what makes"
                + " one handover one device",
                Vouchers.redeem(keys, ALICE, a, DAY) == Vouchers.Verdict.ALREADY_REDEEMED);
        ok("the store records the day it was redeemed",
                DAY.equals(Vouchers.of(keys, ALICE).redeemedOn()));
        ok("and the OTHER person's voucher is untouched by that",
                !Vouchers.of(keys, BORIS).spent()
                        && Vouchers.redeem(keys, BORIS, b, DAY) == Vouchers.Verdict.ACCEPTED);

        // ---- a store that disagrees with itself ------------------------------
        Path second = work.resolve("second");
        Vouchers.issue(second, ALICE, DAY);
        Files.writeString(Vouchers.file(second),
                Files.readString(Vouchers.file(second))
                        + ALICE + "\t" + Vouchers.hash(ALICE, "AAAA-AAAA-AAAA") + "\t"
                        + DAY + "\t\n");
        boolean refusedTwice = false;
        try {
            Vouchers.of(second, ALICE);
        } catch (IllegalArgumentException e) {
            refusedTwice = e.getMessage().contains("2 vouchers");
        }
        ok("A CODE WITH TWO VOUCHERS IN THE STORE IS A REFUSAL and not a choice between them:"
                + " nothing here can tell which one was handed over", refusedTwice);

        System.out.println();
        System.out.println(checks + " checks, " + failures + " failures");
        System.exit(failures == 0 ? 0 : 1);
    }
}
