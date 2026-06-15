package com.apollo.fscdt.service;

import com.apollo.fscdt.crypto.AbeCodec;
import com.apollo.fscdt.crypto.AesGcm;
import com.apollo.fscdt.crypto.CpAbe;
import com.apollo.fscdt.crypto.CryptoUtil;
import com.apollo.fscdt.model.StoredObjectRecord;

import it.unisa.dia.gas.jpbc.Element;

/**
 * Data User - obtains a CP-ABE secret key and decrypts an object only if its
 * attributes satisfy the policy; otherwise access is cryptographically denied.
 */
public class DataUserService {

    private final KeyAuthorityService ka;
    private final CloudStorageService storage;

    public DataUserService(KeyAuthorityService ka, CloudStorageService storage) {
        this.ka = ka;
        this.storage = storage;
    }

    /** Request a CP-ABE secret key (encoded) for the authenticated user. */
    public byte[] obtainKey(String username, String password) {
        return ka.issueSecretKey(username, password);
    }

    public byte[] access(byte[] secretKeyBytes, String cloud, String objectId) {
        StoredObjectRecord r = storage.get(cloud, objectId);

        if (!ka.verifyObjectHeader(r.headerBytes(), r.provenanceTag)) {
            throw new AccessDenied("object provenance signature invalid");
        }

        CpAbe.Ciphertext ct = AbeCodec.decodeCiphertext(r.abeCiphertext);
        CpAbe.SecretKey sk = AbeCodec.decodeSecretKey(secretKeyBytes);

        Element K = CpAbe.decrypt(ka.publicKey(), sk, ct);
        if (K == null) {
            throw new AccessDenied("attributes do not satisfy the access policy");
        }
        try {
            byte[] symKey = CryptoUtil.kdf(K.toBytes());
            return AesGcm.decrypt(symKey, r.payload, r.filename.getBytes("UTF-8"));
        } catch (Exception e) {
            // AES tag mismatch -> wrong key recovered
            throw new AccessDenied("payload decryption failed: " + e.getMessage());
        }
    }
}
