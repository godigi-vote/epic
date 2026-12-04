package lks.evote.epic;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;

/**
 * `epic.lks`'s OWN RECORD OF WHO ENROLLED, read back -- `devices.tsv`, written
 * by Enrol and read here and nowhere else.
 *
 * WHY THIS IS THE FILE Authenticate CONSULTS, and not the key file beside it.
 * Enrol writes two things: a device key under `devices/<code>.key` and a LINE
 * in `devices.tsv` naming the public half it bound. A program that verified a
 * device proof against the private key it had just signed with would be a
 * program agreeing with itself; verifying against the RECORDED public half is
 * what makes the enrolment load-bearing, so a device key that is not the
 * enrolled one is refused rather than believed. docs/THE-ENROLMENT-SYNC.md §4
 * is why this binding may live only here: the register is forbidden to hold a
 * device key, and this is the file that means it does not have to.
 *
 * A CODE RECORDED TWICE IS A REFUSAL AND NOT A LAST-ONE-WINS. Enrol already
 * refuses a second enrolment, so two lines for one code means this file was
 * edited or two installations' files were concatenated -- and nothing here can
 * tell which device the person holds. The same stance config.js takes for a key
 * set twice, for the same reason: a file whose author believed one of two
 * lines.
 */
public final class Devices {

    private Devices() {
    }

    public static Path file(Path keyDir) {
        return keyDir.resolve("devices.tsv");
    }

    /**
     * The public half recorded for one code, or null if that code has not
     * enrolled on this installation.
     */
    public static PublicKey recorded(Path keyDir, String code)
            throws IOException, GeneralSecurityException {
        Path tsv = file(keyDir);
        if (!Files.exists(tsv)) {
            return null;
        }
        List<String> found = new ArrayList<>();
        for (String line : Files.readString(tsv, StandardCharsets.UTF_8).split("\n")) {
            String trimmed = line.strip();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            String[] field = trimmed.split("\t");
            if (field.length >= 2 && field[0].equals(code)) {
                found.add(field[1]);
            }
        }
        if (found.isEmpty()) {
            return null;
        }
        if (found.size() > 1) {
            throw new IllegalArgumentException(code + " is recorded " + found.size()
                    + " times in " + tsv + ", and nothing here can tell which device the"
                    + " person holds: refusing rather than taking the last line");
        }
        return EnrolmentRecord.publicKey(found.get(0));
    }
}
