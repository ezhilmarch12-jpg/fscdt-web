package com.apollo.fscdt.model;

import java.util.List;

/** A registered data owner or data user. */
public class Account {
    public String username;
    public String email;
    public String group;
    public String role;            // "owner" | "user"
    public List<String> attributes;
    public byte[] pwHash;
    public byte[] pwSalt;
    public byte[] credentialTag;   // HMAC by Key Authority over the credential

    public Account() {
    }

    public Account(String username, String email, String group, String role,
                   List<String> attributes) {
        this.username = username;
        this.email = email;
        this.group = group;
        this.role = role;
        this.attributes = attributes;
    }
}
