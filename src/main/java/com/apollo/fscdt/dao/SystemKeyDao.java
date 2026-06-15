package com.apollo.fscdt.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

/**
 * Persists the Key Authority's CP-ABE public key, master key and HMAC key as a
 * single row. In production the master key would live in an HSM/KMS rather than
 * the application database; it is persisted here so the demo survives restarts.
 */
public class SystemKeyDao {

    public static final class Bundle {
        public byte[] publicKey;
        public byte[] masterKey;
        public byte[] macKey;
    }

    public Bundle load() {
        String sql = "SELECT public_key,master_key,mac_key FROM system_keys WHERE id=1";
        try (Connection c = Db.getConnection();
             PreparedStatement ps = c.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            if (!rs.next()) {
                return null;
            }
            Bundle b = new Bundle();
            b.publicKey = rs.getBytes("public_key");
            b.masterKey = rs.getBytes("master_key");
            b.macKey = rs.getBytes("mac_key");
            return b;
        } catch (Exception e) {
            throw new RuntimeException("load system keys failed", e);
        }
    }

    public void save(Bundle b) {
        String sql = "REPLACE INTO system_keys(id,public_key,master_key,mac_key) "
                + "VALUES(1,?,?,?)";
        try (Connection c = Db.getConnection();
             PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setBytes(1, b.publicKey);
            ps.setBytes(2, b.masterKey);
            ps.setBytes(3, b.macKey);
            ps.executeUpdate();
        } catch (Exception e) {
            throw new RuntimeException("save system keys failed", e);
        }
    }
}
