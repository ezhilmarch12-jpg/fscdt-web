package com.apollo.fscdt.service;

import com.apollo.fscdt.crypto.AbeCodec;
import com.apollo.fscdt.crypto.CpAbe;
import com.apollo.fscdt.crypto.CryptoUtil;
import com.apollo.fscdt.dao.AccountDao;
import com.apollo.fscdt.dao.SystemKeyDao;
import com.apollo.fscdt.model.Account;

import java.util.List;

/**
 * Key Authority (Group Authority) - Chapter 3, Section 3.1.2.
 *
 * Owns the CP-ABE master key, registers/authenticates accounts, issues per-user
 * secret keys, manages groups and the group key's signature (HMAC), and signs
 * stored-object provenance headers.
 */
public class KeyAuthorityService {

    private final List<String> universe;
    private final AccountDao accountDao = new AccountDao();
    private CpAbe.PublicKey pk;
    private CpAbe.MasterKey mk;
    private byte[] macKey;

    public KeyAuthorityService(List<String> universe) {
        this.universe = universe;
        bootstrap();
    }

    private void bootstrap() {
        SystemKeyDao skd = new SystemKeyDao();
        SystemKeyDao.Bundle b = skd.load();
        if (b != null) {
            this.pk = AbeCodec.decodePublicKey(b.publicKey);
            this.mk = AbeCodec.decodeMasterKey(b.masterKey);
            this.macKey = b.macKey;
            return;
        }
        CpAbe.Keys keys = CpAbe.setup(universe);
        this.pk = keys.pk;
        this.mk = keys.mk;
        this.macKey = CryptoUtil.randomBytes(32);
        SystemKeyDao.Bundle nb = new SystemKeyDao.Bundle();
        nb.publicKey = AbeCodec.encodePublicKey(pk);
        nb.masterKey = AbeCodec.encodeMasterKey(mk);
        nb.macKey = macKey;
        skd.save(nb);
    }

    public CpAbe.PublicKey publicKey() {
        return pk;
    }

    public CpAbe.MasterKey masterKey() {
        return mk;
    }

    public List<String> universe() {
        return universe;
    }

    // ---- registration / auth -------------------------------------------

    public Account register(String username, String email, String group,
                            String password, String role, List<String> attributes) {
        try {
            if (accountDao.exists(username)) {
                throw new IllegalStateException("username already registered: " + username);
            }
            for (String a : attributes) {
                if (!universe.contains(a)) {
                    throw new IllegalArgumentException("attribute not in universe: " + a);
                }
            }
            Account acct = new Account(username, email, group, role, attributes);
            acct.pwSalt = CryptoUtil.randomBytes(16);
            acct.pwHash = CryptoUtil.hashPassword(password, acct.pwSalt);
            String sortedAttrs = String.join(",", sorted(attributes));
            String cred = username + "|" + email + "|" + group + "|" + role + "|" + sortedAttrs;
            acct.credentialTag = CryptoUtil.hmac(macKey, cred.getBytes("UTF-8"));
            accountDao.ensureGroup(group, CryptoUtil.randomBytes(32));
            accountDao.save(acct);
            return acct;
        } catch (RuntimeException re) {
            throw re;
        } catch (Exception e) {
            throw new RuntimeException("registration failed", e);
        }
    }

    public boolean login(String username, String password) {
        try {
            Account a = accountDao.find(username);
            return a != null && CryptoUtil.verifyPassword(password, a.pwSalt, a.pwHash);
        } catch (Exception e) {
            throw new RuntimeException("login failed", e);
        }
    }

    public Account account(String username) {
        return accountDao.find(username);
    }

    public boolean verifyCredential(Account a) {
        try {
            String cred = a.username + "|" + a.email + "|" + a.group + "|" + a.role
                    + "|" + String.join(",", sorted(a.attributes));
            return CryptoUtil.hmacVerify(macKey, cred.getBytes("UTF-8"), a.credentialTag);
        } catch (Exception e) {
            return false;
        }
    }

    // ---- CP-ABE key issuance -------------------------------------------

    /** Issue a CP-ABE secret key (encoded) bound to the user's attributes. */
    public byte[] issueSecretKey(String username, String password) {
        if (!login(username, password)) {
            throw new SecurityException("authentication failed");
        }
        Account a = accountDao.find(username);
        CpAbe.SecretKey sk = CpAbe.keygen(pk, mk, a.attributes);
        return AbeCodec.encodeSecretKey(sk);
    }

    // ---- provenance / group signatures ---------------------------------

    public byte[] signObjectHeader(byte[] header) {
        try {
            return CryptoUtil.hmac(macKey, header);
        } catch (Exception e) {
            throw new RuntimeException("sign failed", e);
        }
    }

    public boolean verifyObjectHeader(byte[] header, byte[] tag) {
        try {
            return CryptoUtil.hmacVerify(macKey, header, tag);
        } catch (Exception e) {
            return false;
        }
    }

    public byte[] groupSignature(String group) {
        try {
            List<String> members = accountDao.groupMembers(group);
            byte[] gk = accountDao.groupKey(group);
            String msg = group + "|" + String.join(",", members);
            byte[] base = msg.getBytes("UTF-8");
            byte[] joined = new byte[base.length + (gk == null ? 0 : gk.length)];
            System.arraycopy(base, 0, joined, 0, base.length);
            if (gk != null) {
                System.arraycopy(gk, 0, joined, base.length, gk.length);
            }
            return CryptoUtil.hmac(macKey, joined);
        } catch (Exception e) {
            throw new RuntimeException("group signature failed", e);
        }
    }

    private static List<String> sorted(List<String> in) {
        java.util.List<String> copy = new java.util.ArrayList<String>(in);
        java.util.Collections.sort(copy);
        return copy;
    }
}
