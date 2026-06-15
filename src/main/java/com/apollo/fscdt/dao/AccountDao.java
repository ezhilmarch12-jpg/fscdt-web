package com.apollo.fscdt.dao;

import com.apollo.fscdt.model.Account;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Persistence for {@link Account}s and group keys. */
public class AccountDao {

    public void save(Account a) {
        String sql = "INSERT INTO accounts(username,email,group_name,role,attributes,"
                + "pw_hash,pw_salt,credential_tag) VALUES(?,?,?,?,?,?,?,?)";
        try (Connection c = Db.getConnection();
             PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, a.username);
            ps.setString(2, a.email);
            ps.setString(3, a.group);
            ps.setString(4, a.role);
            ps.setString(5, String.join(",", a.attributes));
            ps.setBytes(6, a.pwHash);
            ps.setBytes(7, a.pwSalt);
            ps.setBytes(8, a.credentialTag);
            ps.executeUpdate();
        } catch (Exception e) {
            throw new RuntimeException("save account failed", e);
        }
    }

    public Account find(String username) {
        String sql = "SELECT username,email,group_name,role,attributes,pw_hash,"
                + "pw_salt,credential_tag FROM accounts WHERE username=?";
        try (Connection c = Db.getConnection();
             PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                Account a = new Account();
                a.username = rs.getString("username");
                a.email = rs.getString("email");
                a.group = rs.getString("group_name");
                a.role = rs.getString("role");
                String attrs = rs.getString("attributes");
                a.attributes = (attrs == null || attrs.isEmpty())
                        ? new ArrayList<String>()
                        : new ArrayList<String>(Arrays.asList(attrs.split(",")));
                a.pwHash = rs.getBytes("pw_hash");
                a.pwSalt = rs.getBytes("pw_salt");
                a.credentialTag = rs.getBytes("credential_tag");
                return a;
            }
        } catch (Exception e) {
            throw new RuntimeException("find account failed", e);
        }
    }

    public boolean exists(String username) {
        return find(username) != null;
    }

    // ---- groups ---------------------------------------------------------

    public void ensureGroup(String name, byte[] groupKey) {
        String sql = "INSERT IGNORE INTO `groups`(name,group_key) VALUES(?,?)";
        try (Connection c = Db.getConnection();
             PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, name);
            ps.setBytes(2, groupKey);
            ps.executeUpdate();
        } catch (Exception e) {
            throw new RuntimeException("ensure group failed", e);
        }
    }

    public List<String> groupMembers(String group) {
        String sql = "SELECT username FROM accounts WHERE group_name=? ORDER BY username";
        List<String> out = new ArrayList<String>();
        try (Connection c = Db.getConnection();
             PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, group);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(rs.getString(1));
                }
            }
        } catch (Exception e) {
            throw new RuntimeException("group members failed", e);
        }
        return out;
    }

    public byte[] groupKey(String group) {
        String sql = "SELECT group_key FROM `groups` WHERE name=?";
        try (Connection c = Db.getConnection();
             PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, group);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getBytes(1) : null;
            }
        } catch (Exception e) {
            throw new RuntimeException("group key failed", e);
        }
    }
}
