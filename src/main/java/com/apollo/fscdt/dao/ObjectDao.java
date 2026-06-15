package com.apollo.fscdt.dao;

import com.apollo.fscdt.model.StoredObjectRecord;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;

/**
 * Persistence for encrypted objects. The {@code cloud_name} column models which
 * cloud storage server holds an object; migration moves a row's bytes verbatim
 * from one cloud to another.
 */
public class ObjectDao {

    public void put(StoredObjectRecord r) {
        String sql = "REPLACE INTO stored_objects(object_id,cloud_name,owner_id,"
                + "filename,mime,policy,abe_ct,payload,provenance_tag) "
                + "VALUES(?,?,?,?,?,?,?,?,?)";
        try (Connection c = Db.getConnection();
             PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, r.objectId);
            ps.setString(2, r.cloudName);
            ps.setString(3, r.ownerId);
            ps.setString(4, r.filename);
            ps.setString(5, r.mime);
            ps.setString(6, r.policy);
            ps.setBytes(7, r.abeCiphertext);
            ps.setBytes(8, r.payload);
            ps.setBytes(9, r.provenanceTag);
            ps.executeUpdate();
        } catch (Exception e) {
            throw new RuntimeException("put object failed", e);
        }
    }

    public StoredObjectRecord get(String cloud, String objectId) {
        String sql = "SELECT * FROM stored_objects WHERE cloud_name=? AND object_id=?";
        try (Connection c = Db.getConnection();
             PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, cloud);
            ps.setString(2, objectId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? map(rs) : null;
            }
        } catch (Exception e) {
            throw new RuntimeException("get object failed", e);
        }
    }

    public boolean exists(String cloud, String objectId) {
        return get(cloud, objectId) != null;
    }

    public void delete(String cloud, String objectId) {
        String sql = "DELETE FROM stored_objects WHERE cloud_name=? AND object_id=?";
        try (Connection c = Db.getConnection();
             PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, cloud);
            ps.setString(2, objectId);
            ps.executeUpdate();
        } catch (Exception e) {
            throw new RuntimeException("delete object failed", e);
        }
    }

    public List<StoredObjectRecord> listByCloud(String cloud) {
        String sql = "SELECT * FROM stored_objects WHERE cloud_name=? ORDER BY filename";
        List<StoredObjectRecord> out = new ArrayList<StoredObjectRecord>();
        try (Connection c = Db.getConnection();
             PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, cloud);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(map(rs));
                }
            }
        } catch (Exception e) {
            throw new RuntimeException("list objects failed", e);
        }
        return out;
    }

    private StoredObjectRecord map(ResultSet rs) throws Exception {
        StoredObjectRecord r = new StoredObjectRecord();
        r.objectId = rs.getString("object_id");
        r.cloudName = rs.getString("cloud_name");
        r.ownerId = rs.getString("owner_id");
        r.filename = rs.getString("filename");
        r.mime = rs.getString("mime");
        r.policy = rs.getString("policy");
        r.abeCiphertext = rs.getBytes("abe_ct");
        r.payload = rs.getBytes("payload");
        r.provenanceTag = rs.getBytes("provenance_tag");
        return r;
    }
}
