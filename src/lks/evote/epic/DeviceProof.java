package lks.evote.epic;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Instant;

/**
 * THE DEVICE'S PROOF OF POSSESSION, and the one artefact in this flow that
 * NEVER LEAVES `epic.lks` -- FORMATS.md §4, built 2026-12-05.
 *
 * ====================================================================
 * WHY IT IS A SEPARATE FORMAT AND WHY IT GOES NOWHERE
 * ====================================================================
 *
 * §9's architectural point: `roles/identity` must not verify a device
 * signature. In the real system eParaksts authenticates the person and our side
 * verifies THE PROVIDER's assertion, so the stand-in keeps that division
 * exactly -- the phone proves possession to `epic.lks`, and `epic.lks` vouches
 * to the relying party with AuthAssertion. Three things fall out of it and each
 * is a property rather than a convenience:
 *
 *   1. NOBODY DOWNSTREAM HOLDS A DEVICE KEY, so §4's rule survives intact:
 *      holding one would let a relying party recognise a device.
 *   2. WE DO NOT RE-IMPLEMENT IDENTITY ASSURANCE. What the relying party checks
 *      is one signature from one provisioned key, today and after eParaksts
 *      replaces this.
 *   3. WHAT IS WEAK IS WEAK IN ONE PLACE. A stand-in that attests a person
 *      badly attests them badly here and nowhere else, which is what lets the
 *      honesty line -- a stand-in identity is not an identity -- attach to a
 *      single component.
 *
 * ====================================================================
 * THE SIGNED BYTES -- 106, fixed and big-endian
 * ====================================================================
 *
 *     0   1   0x52, the domain tag for a device proof
 *     1   1   format version, 0x02
 *     2   32  election
 *     34  32  code_hash
 *     66  32  challenge -- the RELYING PARTY's, passed through to the device
 *     98  8   proved_at -- MILLISECONDS since 1970-01-01T00:00:00Z
 *     = 106
 *
 * THE CHALLENGE IS WHY VERSION 2 EXISTS, and it is the field that makes the
 * chain hold rather than merely lengthen it. Without the device signing over
 * the relying party's nonce, `epic.lks` could answer a challenge THE DEVICE
 * NEVER SAW -- and the mechanism would then attest the provider's liveness
 * instead of the person's, which is the one thing it is for. So the nonce
 * travels relying party -> `epic.lks` -> device and comes back signed twice.
 *
 * THE SAME SHAPE AS AN ASSERTION AND A DIFFERENT TAG, which is the point: the
 * two are the same statement made by two parties, so a shared tag would let a
 * device's own proof be presented to a relying party AS the provider's
 * assertion if a key were ever reused. The tag is the separation that does not
 * depend on key hygiene.
 *
 * WHAT IT IS NOT: a signature on a ballot. Decision 10 puts the qualified key
 * in LVRTC's HSM and the ballot is signed by nobody's identity key, here or in
 * the real thing -- a stand-in that signed a ballot would be testing a system
 * nobody is proposing.
 *
 * AND WHAT CHECKING IT PROVES, stated narrowly: that whoever produced it holds
 * the private half of the key `Enrol` RECORDED for that code. On a phone that
 * key is generated inside StrongBox and cannot leave; here it is a file, and
 * that difference is THE SIMULATION rather than a shortcut (README.md).
 */
public final class DeviceProof {

    public static final byte TAG = 0x52;
    public static final byte VERSION = 0x02;
    public static final int SIGNED_LENGTH = 106;
    private static final String ALGORITHM = "Ed25519";

    private DeviceProof() {
    }

    public static byte[] signedBytes(byte[] election, String code, byte[] challenge,
            Instant provedAt) {
        if (election.length != 32) {
            throw new IllegalArgumentException("an election is a 32-byte manifest hash");
        }
        if (challenge == null || challenge.length != AuthAssertion.CHALLENGE_LENGTH) {
            throw new IllegalArgumentException("a device proves possession over the RELYING"
                    + " PARTY's challenge, which is " + AuthAssertion.CHALLENGE_LENGTH
                    + " bytes");
        }
        return ByteBuffer.allocate(SIGNED_LENGTH)
                .put(TAG)
                .put(VERSION)
                .put(election)
                .put(EnrolmentRecord.codeHash(code))
                .put(challenge)
                .putLong(provedAt.toEpochMilli())
                .array();
    }

    public static byte[] sign(PrivateKey deviceKey, byte[] election, String code,
            byte[] challenge, Instant provedAt) throws GeneralSecurityException {
        Signature signer = Signature.getInstance(ALGORITHM);
        signer.initSign(deviceKey);
        signer.update(signedBytes(election, code, challenge, provedAt));
        return signer.sign();
    }

    /**
     * Verified against the public half the ENROLMENT RECORDED, which is the
     * only check worth performing: verifying against the file the proof was
     * just signed with would be a program agreeing with itself, and the defect
     * it would miss is a device key that is not the enrolled one.
     */
    public static boolean verify(PublicKey enrolledDeviceKey, byte[] election, String code,
            byte[] challenge, Instant provedAt, byte[] signature) {
        try {
            Signature verifier = Signature.getInstance(ALGORITHM);
            verifier.initVerify(enrolledDeviceKey);
            verifier.update(signedBytes(election, code, challenge, provedAt));
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }
}
