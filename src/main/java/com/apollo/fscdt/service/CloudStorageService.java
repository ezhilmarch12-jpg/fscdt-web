package com.apollo.fscdt.service;

import com.apollo.fscdt.dao.ObjectDao;
import com.apollo.fscdt.model.MigrationReceipt;
import com.apollo.fscdt.model.StoredObjectRecord;

import java.util.List;

/**
 * Cloud Storage Server + Cloud Service Provider.
 *
 * A storage server holds opaque encrypted records keyed by (cloud, objectId).
 * The provider migrates records between clouds by copying bytes verbatim - it
 * never decrypts or re-encrypts, so privacy is preserved by construction.
 */
public class CloudStorageService {

    private final ObjectDao dao = new ObjectDao();

    public void put(StoredObjectRecord r) {
        dao.put(r);
    }

    public StoredObjectRecord get(String cloud, String objectId) {
        StoredObjectRecord r = dao.get(cloud, objectId);
        if (r == null) {
            throw new IllegalArgumentException(
                    "object '" + objectId + "' not found on " + cloud);
        }
        return r;
    }

    public boolean exists(String cloud, String objectId) {
        return dao.exists(cloud, objectId);
    }

    public List<StoredObjectRecord> list(String cloud) {
        return dao.listByCloud(cloud);
    }

    public void delete(String cloud, String objectId) {
        dao.delete(cloud, objectId);
    }

    // ---- Cloud Service Provider: migration -----------------------------

    public MigrationReceipt migrate(String objectId, String source, String dest,
                                    boolean keepSource) {
        StoredObjectRecord r = get(source, objectId);   // opaque ciphertext
        StoredObjectRecord copy = new StoredObjectRecord();
        copy.objectId = r.objectId;
        copy.cloudName = dest;
        copy.ownerId = r.ownerId;
        copy.filename = r.filename;
        copy.mime = r.mime;
        copy.policy = r.policy;
        copy.abeCiphertext = r.abeCiphertext;   // bytes copied verbatim
        copy.payload = r.payload;               // no re-encryption
        copy.provenanceTag = r.provenanceTag;
        dao.put(copy);
        if (!keepSource) {
            dao.delete(source, objectId);
        }
        int moved = (r.abeCiphertext != null ? r.abeCiphertext.length : 0)
                + (r.payload != null ? r.payload.length : 0);
        return new MigrationReceipt(objectId, source, dest, moved);
    }
}
