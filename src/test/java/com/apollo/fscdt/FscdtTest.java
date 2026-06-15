package com.apollo.fscdt;

import com.apollo.fscdt.crypto.*;
import com.apollo.fscdt.service.*;

import it.unisa.dia.gas.jpbc.Element;
import org.junit.BeforeClass;
import org.junit.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.*;

/**
 * End-to-end CP-ABE tests for the FSCDT framework.
 * Requires JPBC on the classpath (resolves via Maven: mvn test).
 *
 * Tests are numbered to match the security claims in Chapter 3:
 *   T1  setup produces valid group generators / GT element
 *   T2  authorised user (satisfies policy) decrypts successfully
 *   T3  unauthorised user (fails policy) is cryptographically denied
 *   T4  cloud migration: ciphertext copy decrypts identically on both clouds
 *   T5  collusion resistance: two partial-attribute users cannot combine keys
 *   T6  AES-GCM round-trip and tamper detection
 *   T7  PBKDF2 password verify/reject
 *   T8  provenance HMAC sign/verify
 *   T9  access tree: AND, OR, THRESHOLD gates
 *   T10 policy parser: nested S-expression
 */
public class FscdtTest {

    private static final List<String> UNIVERSE = Arrays.asList(
            "role:doctor", "role:nurse",
            "dept:cardiology", "dept:oncology",
            "level:senior", "level:junior",
            "group:hospitalA");

    private static final String POLICY =
            "AND(group:hospitalA, OR(AND(role:doctor, dept:cardiology), level:senior))";

    private static CpAbe.Keys KEYS;

    @BeforeClass
    public static void setup() {
        KEYS = CpAbe.setup(UNIVERSE);
        assertNotNull(KEYS.pk);
        assertNotNull(KEYS.mk);
    }

    // T1 – setup sanity
    @Test
    public void t1_setupValid() {
        assertNotNull(KEYS.pk.g);
        assertNotNull(KEYS.pk.eggAlpha);
        assertEquals(UNIVERSE.size(), KEYS.pk.T.length);
    }

    // T2 – authorised decrypt
    @Test
    public void t2_authorisedDecrypt() {
        List<String> attrs = Arrays.asList("group:hospitalA", "role:doctor", "dept:cardiology");
        CpAbe.SecretKey sk = CpAbe.keygen(KEYS.pk, KEYS.mk, attrs);
        CpAbe.EncResult enc = CpAbe.encrypt(KEYS.pk, POLICY);
        Element K2 = CpAbe.decrypt(KEYS.pk, sk, enc.ct);
        assertNotNull("authorised user should decrypt", K2);
        assertArrayEquals("recovered key must match", enc.K.toBytes(), K2.toBytes());
    }

    // T3 – unauthorised denied
    @Test
    public void t3_unauthorisedDenied() {
        List<String> attrs = Arrays.asList("group:hospitalA", "role:nurse");
        CpAbe.SecretKey sk = CpAbe.keygen(KEYS.pk, KEYS.mk, attrs);
        CpAbe.EncResult enc = CpAbe.encrypt(KEYS.pk, POLICY);
        Element K2 = CpAbe.decrypt(KEYS.pk, sk, enc.ct);
        assertNull("unauthorised user must be denied", K2);
    }

    // T4 – migration: re-encrypt == false, post-migration decrypt works
    @Test
    public void t4_migrationCiphertextIntact() throws Exception {
        List<String> attrs = Arrays.asList("group:hospitalA", "level:senior");
        CpAbe.SecretKey sk = CpAbe.keygen(KEYS.pk, KEYS.mk, attrs);
        CpAbe.EncResult enc = CpAbe.encrypt(KEYS.pk, POLICY);
        byte[] aesKey = CryptoUtil.kdf(enc.K.toBytes());
        byte[] payload = AesGcm.encrypt(aesKey, "CONFIDENTIAL".getBytes(), "file".getBytes());

        // Simulate cloud migration: copy ciphertext bytes verbatim
        byte[] ctBytes = AbeCodec.encodeCiphertext(enc.ct);
        CpAbe.Ciphertext ctCopy = AbeCodec.decodeCiphertext(ctBytes);

        Element K2 = CpAbe.decrypt(KEYS.pk, sk, ctCopy);
        assertNotNull(K2);
        byte[] aesKey2 = CryptoUtil.kdf(K2.toBytes());
        byte[] plain = AesGcm.decrypt(aesKey2, payload, "file".getBytes());
        assertArrayEquals("CONFIDENTIAL".getBytes(), plain);
    }

    // T5 – collusion resistance
    @Test
    public void t5_collusionResistance() {
        // User A holds {group:hospitalA, role:doctor} – missing dept:cardiology
        // User B holds {group:hospitalA, dept:cardiology} – missing role:doctor
        // Neither satisfies AND(role:doctor, dept:cardiology) alone.
        // Mixing their D_j components should not yield the secret.
        List<String> attrsA = Arrays.asList("group:hospitalA", "role:doctor");
        List<String> attrsB = Arrays.asList("group:hospitalA", "dept:cardiology");
        CpAbe.SecretKey skA = CpAbe.keygen(KEYS.pk, KEYS.mk, attrsA);
        CpAbe.SecretKey skB = CpAbe.keygen(KEYS.pk, KEYS.mk, attrsB);
        CpAbe.EncResult enc = CpAbe.encrypt(KEYS.pk, POLICY);

        assertNull("User A alone denied", CpAbe.decrypt(KEYS.pk, skA, enc.ct));
        assertNull("User B alone denied", CpAbe.decrypt(KEYS.pk, skB, enc.ct));
        // Collusion attempt: construct a hybrid key with D from A and Dj from both
        CpAbe.SecretKey hybrid = new CpAbe.SecretKey();
        hybrid.D = skA.D;
        hybrid.attributes = new String[]{"group:hospitalA", "role:doctor", "dept:cardiology"};
        hybrid.Dj = new byte[][]{skA.Dj[0], skA.Dj[1], skB.Dj[1]};
        Element Kc = CpAbe.decrypt(KEYS.pk, hybrid, enc.ct);
        // Collusion should fail: the per-user r values differ so the equation doesn't close.
        assertTrue("collusion should not recover the correct key",
                Kc == null || !Arrays.equals(Kc.toBytes(), enc.K.toBytes()));
    }

    // T6 – AES-GCM round-trip + tamper
    @Test
    public void t6_aesGcm() throws Exception {
        byte[] key = CryptoUtil.randomBytes(32);
        byte[] pt = "Patient record #4471".getBytes();
        byte[] blob = AesGcm.encrypt(key, pt, "aad".getBytes());
        byte[] back = AesGcm.decrypt(key, blob, "aad".getBytes());
        assertArrayEquals(pt, back);
        blob[blob.length - 1] ^= 0xFF;
        try {
            AesGcm.decrypt(key, blob, "aad".getBytes());
            fail("tamper should be detected");
        } catch (Exception e) {
            // expected
        }
    }

    // T7 – PBKDF2 passwords
    @Test
    public void t7_passwordHashing() throws Exception {
        byte[] salt = CryptoUtil.randomBytes(16);
        byte[] hash = CryptoUtil.hashPassword("Str0ng!", salt);
        assertTrue(CryptoUtil.verifyPassword("Str0ng!", salt, hash));
        assertFalse(CryptoUtil.verifyPassword("wrong", salt, hash));
    }

    // T8 – HMAC provenance
    @Test
    public void t8_hmac() throws Exception {
        byte[] key = CryptoUtil.randomBytes(32);
        byte[] header = "obj1|alice|report.pdf|document|POLICY".getBytes();
        byte[] tag = CryptoUtil.hmac(key, header);
        assertTrue(CryptoUtil.hmacVerify(key, header, tag));
        assertFalse(CryptoUtil.hmacVerify(key, "tampered".getBytes(), tag));
    }

    // T9 – access tree gates
    @Test
    public void t9_accessTree() {
        AccessTree.Node root = AccessTree.and(
                AccessTree.attribute("A"),
                AccessTree.or(AccessTree.attribute("B"), AccessTree.attribute("C")));
        List<AccessTree.Node> leaves = AccessTree.enumerateLeaves(root);
        assertEquals(3, leaves.size());
    }

    // T10 – policy parser
    @Test
    public void t10_policyParser() {
        AccessTree.Node root = PolicyParser.parse(POLICY);
        List<AccessTree.Node> leaves = AccessTree.enumerateLeaves(root);
        assertEquals(4, leaves.size());
        // leaf attrs: group:hospitalA, role:doctor, dept:cardiology, level:senior
        long attrLeaves = leaves.stream().filter(n -> n.attr != null).count();
        assertEquals(4, attrLeaves);
    }
}
