package com.apollo.fscdt.crypto;

import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES-256-GCM authenticated encryption for bulk payloads (documents, photos,
 * videos). Uses only the built-in JCE, so no external dependency is required.
 *
 * <p>Output layout is {@code IV (12 bytes) || ciphertext || GCM tag (16 bytes)}
 * returned as a single byte array.</p>
 */
public final class AesGcm {

    private static final int IV_LEN = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RNG = new SecureRandom();

    private AesGcm() {
    }

    public static byte[] encrypt(byte[] key, byte[] plaintext, byte[] aad) throws Exception {
        byte[] iv = new byte[IV_LEN];
        RNG.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(TAG_BITS, iv));
        if (aad != null) {
            c.updateAAD(aad);
        }
        byte[] ct = c.doFinal(plaintext);
        byte[] out = new byte[IV_LEN + ct.length];
        System.arraycopy(iv, 0, out, 0, IV_LEN);
        System.arraycopy(ct, 0, out, IV_LEN, ct.length);
        return out;
    }

    public static byte[] decrypt(byte[] key, byte[] blob, byte[] aad) throws Exception {
        byte[] iv = new byte[IV_LEN];
        System.arraycopy(blob, 0, iv, 0, IV_LEN);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(TAG_BITS, iv));
        if (aad != null) {
            c.updateAAD(aad);
        }
        return c.doFinal(blob, IV_LEN, blob.length - IV_LEN);
    }
}
