package com.apollo.fscdt.crypto;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Auxiliary cryptography that depends only on the JCE:
 * <ul>
 *   <li>{@link #kdf} - derive a 256-bit AES key from a serialized GT element;</li>
 *   <li>{@link #hashPassword}/{@link #verifyPassword} - PBKDF2-HMAC-SHA256;</li>
 *   <li>{@link #hmac}/{@link #hmacVerify} - HMAC-SHA256 credentials issued by
 *       the Key Authority (object provenance and group-key signatures).</li>
 * </ul>
 */
public final class CryptoUtil {

    private static final SecureRandom RNG = new SecureRandom();
    private static final int PBKDF2_ITERS = 120_000;

    private CryptoUtil() {
    }

    public static byte[] kdf(byte[] gtElementBytes) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update("FSCDT-CPABE-KEM|".getBytes("UTF-8"));
        return md.digest(gtElementBytes); // 32 bytes -> AES-256 key
    }

    public static byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    // ---- password hashing ----------------------------------------------

    public static byte[] hashPassword(String password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERS, 256);
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return f.generateSecret(spec).getEncoded();
    }

    public static boolean verifyPassword(String password, byte[] salt, byte[] expected)
            throws Exception {
        byte[] got = hashPassword(password, salt);
        return MessageDigest.isEqual(got, expected);
    }

    // ---- HMAC credentials ----------------------------------------------

    public static byte[] hmac(byte[] key, byte[] message) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(message);
    }

    public static boolean hmacVerify(byte[] key, byte[] message, byte[] tag) throws Exception {
        return MessageDigest.isEqual(hmac(key, message), tag);
    }

    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }
}
