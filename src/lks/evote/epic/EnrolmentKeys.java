package lks.evote.epic;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Set;

/**
 * `epic.lks`'s KEYS: the enrolment authority's, and one per enrolled device.
 *
 * ====================================================================
 * WHY THESE ARE FILES AND THE COMMISSION'S IS A KEYSTORE
 * ====================================================================
 *
 * publish/close.sh makes the commission's key with keytool, by a human act, on
 * a machine that is none of the services, because A KEY A PROGRAM CAN CREATE
 * FOR ITSELF IS A KEY THAT CAN CLOSE AN ELECTION FOR ITSELF. That argument does
 * not reach here, and saying why is better than copying the ceremony:
 *
 *   - THE ENROLMENT AUTHORITY'S KEY signs a MARK on a roll row that already
 *     exists (evote.lks's docs/THE-ENROLMENT-SYNC.md §2). It cannot add a voter, so a
 *     program that can sign with it can tell the register that somebody
 *     enrolled -- and the register still refuses a code its roll does not hold.
 *     What makes it trustworthy is not how it was made but that the register
 *     was provisioned with the PUBLIC half out of band.
 *   - A DEVICE KEY, in the real thing, is generated inside StrongBox and
 *     CANNOT LEAVE THE DEVICE (docs/THE-IDENTITY-APP.md §1). Here it is a file,
 *     and that difference is THE SIMULATION rather than a shortcut: a harness
 *     that enrols a thousand identities in a second is evidence about code and
 *     nothing else. README.md says so where a reader meets it.
 *
 * 0600, AND THE MODE IS SET RATHER THAN ASSUMED. Every private key this file
 * writes is unreadable to other local users, which is the same rule
 * roles/PROVISIONING.md applies to a keystore password.
 *
 * NO PASSWORD, DELIBERATELY. A passphrase a harness has to supply
 * non-interactively is a passphrase in a file beside the key, which protects
 * nothing and reads like protection -- the failure docs/FUNDING.md §8.4 counted
 * 84 times on this box. The mode is the control.
 */
public final class EnrolmentKeys {

    private static final String ALGORITHM = "Ed25519";

    private EnrolmentKeys() {
    }

    public static KeyPair generate() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
    }

    /** PKCS8 for the private half, X.509 for the public one, both base64. */
    public static void write(Path directory, String name, KeyPair keys) throws IOException {
        Files.createDirectories(directory);
        Path priv = directory.resolve(name + ".key");
        Path pub = directory.resolve(name + ".pub");
        Files.writeString(priv, Base64.getEncoder().encodeToString(
                keys.getPrivate().getEncoded()) + "\n", StandardCharsets.UTF_8);
        Files.writeString(pub, Base64.getEncoder().encodeToString(
                keys.getPublic().getEncoded()) + "\n", StandardCharsets.UTF_8);
        try {
            Files.setPosixFilePermissions(priv, Set.of(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException e) {
            // A filesystem without POSIX modes is not one this project deploys
            // on, and failing here would be worse than saying so.
            System.err.println("WARNING: " + priv + " could not be set to 0600 on this"
                    + " filesystem, so the private key is readable by whoever can read the"
                    + " directory");
        }
    }

    public static PrivateKey readPrivate(Path file) throws IOException, GeneralSecurityException {
        byte[] encoded = Base64.getDecoder().decode(firstLine(file));
        return KeyFactory.getInstance(ALGORITHM)
                .generatePrivate(new PKCS8EncodedKeySpec(encoded));
    }

    public static PublicKey readPublic(Path file) throws IOException, GeneralSecurityException {
        byte[] encoded = Base64.getDecoder().decode(firstLine(file));
        return KeyFactory.getInstance(ALGORITHM)
                .generatePublic(new X509EncodedKeySpec(encoded));
    }

    public static KeyPair read(Path directory, String name)
            throws IOException, GeneralSecurityException {
        return new KeyPair(readPublic(directory.resolve(name + ".pub")),
                readPrivate(directory.resolve(name + ".key")));
    }

    public static boolean exists(Path directory, String name) {
        return Files.exists(directory.resolve(name + ".key"));
    }

    private static String firstLine(Path file) throws IOException {
        return Files.readString(file, StandardCharsets.UTF_8).strip().split("\n")[0].strip();
    }
}
