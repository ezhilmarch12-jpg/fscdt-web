package com.apollo.fscdt.service;

import com.apollo.fscdt.crypto.AbeCodec;
import com.apollo.fscdt.crypto.AesGcm;
import com.apollo.fscdt.crypto.CpAbe;
import com.apollo.fscdt.crypto.CryptoUtil;
import com.apollo.fscdt.model.MigrationReceipt;
import com.apollo.fscdt.model.StoredObjectRecord;

import java.util.UUID;

/**
 * Data Owner - Chapter 3, Section 3.1.1.
 *
 * Encrypts data locally (CP-ABE KEM + AES-256-GCM) under an attribute policy
 * before uploading, and migrates objects between clouds without decrypting.
 */
public class DataOwnerService {

    private final KeyAuthorityService ka;
    private final CloudStorageService storage;

    public DataOwnerService(KeyAuthorityService ka, CloudStorageService storage) {
        this.ka = ka;
        this.storage = storage;
    }

    public String encryptAndUpload(String ownerUser, String ownerPass, String cloud,
                                   String filename, String mime, byte[] data,
                                   String policy) {
        if (!ka.login(ownerUser, ownerPass)) {
            throw new SecurityException("owner authentication failed");
        }
        try {
            // 1. CP-ABE encapsulate a fresh key under the access policy
            CpAbe.EncResult enc = CpAbe.encrypt(ka.publicKey(), policy);
            byte[] symKey = CryptoUtil.kdf(enc.K.toBytes());

            // 2. AES-256-GCM seal the payload (any size: doc / photo / video)
            byte[] blob = AesGcm.encrypt(symKey, data, filename.getBytes("UTF-8"));

            StoredObjectRecord r = new StoredObjectRecord();
            r.objectId = UUID.randomUUID().toString().replace("-", "");
            r.cloudName = cloud;
            r.ownerId = ownerUser;
            r.filename = filename;
            r.mime = mime;
            r.policy = policy;
            r.abeCiphertext = AbeCodec.encodeCiphertext(enc.ct);
            r.payload = blob;
            r.provenanceTag = ka.signObjectHeader(r.headerBytes());

            storage.put(r);
            return r.objectId;
        } catch (RuntimeException re) {
            throw re;
        } catch (Exception e) {
            throw new RuntimeException("encrypt/upload failed", e);
        }
    }

    public MigrationReceipt migrate(String objectId, String source, String dest,
                                    boolean keepSource) {
        return storage.migrate(objectId, source, dest, keepSource);
    }
}
