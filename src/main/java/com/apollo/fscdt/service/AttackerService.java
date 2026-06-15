package com.apollo.fscdt.service;

import com.apollo.fscdt.crypto.AbeCodec;
import com.apollo.fscdt.crypto.AesGcm;
import com.apollo.fscdt.crypto.CpAbe;
import com.apollo.fscdt.crypto.CryptoUtil;
import com.apollo.fscdt.model.StoredObjectRecord;

import it.unisa.dia.gas.jpbc.Element;

import java.util.Arrays;
import java.util.List;

/**
 * Attacker - security-evaluation harness (not a production component). Models
 * the external adversary from Chapter 3 across three surfaces.
 */
public class AttackerService {

    private final KeyAuthorityService ka;
    private final CloudStorageService storage;

    public AttackerService(KeyAuthorityService ka, CloudStorageService storage) {
        this.ka = ka;
        this.storage = storage;
    }

    public static final class AttackResult {
        public final String name;
        public final boolean succeeded;   // true == attacker recovered plaintext (bad)
        public final String detail;

        public AttackResult(String name, boolean succeeded, String detail) {
            this.name = name;
            this.succeeded = succeeded;
            this.detail = detail;
        }
    }

    /** 1. Curious / breached storage server reads what it holds. */
    public AttackResult readStorage(String cloud, String objectId, byte[] knownPlaintext) {
        StoredObjectRecord r = storage.get(cloud, objectId);
        boolean visible = knownPlaintext != null && contains(r.payload, knownPlaintext);
        return new AttackResult("curious_storage_server", visible,
                "server holds " + (r.payload == null ? 0 : r.payload.length)
                        + " bytes of AES-GCM ciphertext; no symmetric key in record");
    }

    /** 2. Adversary captures the in-transit bytes during a migration. */
    public AttackResult interceptMigration(StoredObjectRecord inTransit, byte[] knownPlaintext) {
        boolean visible = knownPlaintext != null && contains(inTransit.payload, knownPlaintext);
        return new AttackResult("migration_interception", visible,
                "captured bytes are CP-ABE + AES-GCM ciphertext");
    }

    /** 3. Unauthorised user obtains a key for the wrong attribute set. */
    public AttackResult forgeDecrypt(String cloud, String objectId,
                                     List<String> attackerAttributes) {
        CpAbe.SecretKey sk = CpAbe.keygen(ka.publicKey(), ka.masterKey(), attackerAttributes);
        StoredObjectRecord r = storage.get(cloud, objectId);
        CpAbe.Ciphertext ct = AbeCodec.decodeCiphertext(r.abeCiphertext);
        Element K = CpAbe.decrypt(ka.publicKey(), sk, ct);
        if (K == null) {
            return new AttackResult("unauthorised_user_decrypt", false,
                    "CP-ABE denied: " + attackerAttributes + " fail the policy");
        }
        try {
            byte[] pt = AesGcm.decrypt(CryptoUtil.kdf(K.toBytes()), r.payload,
                    r.filename.getBytes("UTF-8"));
            return new AttackResult("unauthorised_user_decrypt", true,
                    "recovered " + pt.length + " plaintext bytes");
        } catch (Exception e) {
            return new AttackResult("unauthorised_user_decrypt", false,
                    "recovered key did not satisfy policy; AES tag failed");
        }
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        if (haystack == null || needle == null || needle.length > haystack.length) {
            return false;
        }
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            if (Arrays.equals(Arrays.copyOfRange(haystack, i, i + needle.length), needle)) {
                return true;
            }
        }
        return false;
    }
}
