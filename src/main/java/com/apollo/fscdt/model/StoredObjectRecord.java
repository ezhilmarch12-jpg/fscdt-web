package com.apollo.fscdt.model;

/**
 * The encrypted record stored on a cloud. Holds the serialized CP-ABE
 * ciphertext (which protects the AES key), the AES-256-GCM payload, the access
 * policy, and an HMAC provenance tag from the Key Authority. No plaintext and
 * no symmetric key is ever stored.
 */
public class StoredObjectRecord {
    public String objectId;
    public String cloudName;       // which cloud storage server holds it
    public String ownerId;
    public String filename;
    public String mime;            // "document" | "photo" | "video"
    public String policy;          // S-expression access policy
    public byte[] abeCiphertext;   // AbeCodec-encoded CpAbe.Ciphertext
    public byte[] payload;         // AES-256-GCM blob (iv || ct || tag)
    public byte[] provenanceTag;   // HMAC over the header

    public byte[] headerBytes() {
        StringBuilder sb = new StringBuilder();
        sb.append(objectId).append('|').append(ownerId).append('|')
          .append(filename).append('|').append(mime).append('|').append(policy);
        try {
            return sb.toString().getBytes("UTF-8");
        } catch (Exception e) {
            return sb.toString().getBytes();
        }
    }
}
