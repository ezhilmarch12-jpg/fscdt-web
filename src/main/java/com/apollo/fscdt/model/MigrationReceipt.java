package com.apollo.fscdt.model;

/** Outcome of a cloud-to-cloud migration. */
public class MigrationReceipt {
    public String objectId;
    public String source;
    public String destination;
    public int bytesMoved;
    public boolean plaintextExposed;   // always false for FSCDT
    public boolean reencrypted;        // always false - bytes copied verbatim

    public MigrationReceipt(String objectId, String source, String destination,
                            int bytesMoved) {
        this.objectId = objectId;
        this.source = source;
        this.destination = destination;
        this.bytesMoved = bytesMoved;
        this.plaintextExposed = false;
        this.reencrypted = false;
    }
}
