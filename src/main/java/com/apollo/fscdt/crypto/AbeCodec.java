package com.apollo.fscdt.crypto;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;

/**
 * Byte serialization for the CP-ABE containers so they can be persisted in
 * MySQL (LONGBLOB) or transmitted. The containers already store their group
 * elements as {@code byte[]} (from {@code Element.toBytes()}), so this codec is
 * pure JDK and independent of JPBC.
 */
public final class AbeCodec {

    private AbeCodec() {
    }

    // ---- helpers --------------------------------------------------------

    private static void writeBytes(DataOutputStream o, byte[] b) throws Exception {
        if (b == null) {
            o.writeInt(-1);
        } else {
            o.writeInt(b.length);
            o.write(b);
        }
    }

    private static byte[] readBytes(DataInputStream in) throws Exception {
        int n = in.readInt();
        if (n < 0) {
            return null;
        }
        byte[] b = new byte[n];
        in.readFully(b);
        return b;
    }

    // ---- PublicKey ------------------------------------------------------

    public static byte[] encodePublicKey(CpAbe.PublicKey pk) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream o = new DataOutputStream(bos);
            o.writeUTF(pk.pairingParams);
            writeBytes(o, pk.g);
            writeBytes(o, pk.h);
            writeBytes(o, pk.eggAlpha);
            o.writeInt(pk.universe.length);
            for (int i = 0; i < pk.universe.length; i++) {
                o.writeUTF(pk.universe[i]);
                writeBytes(o, pk.T[i]);
            }
            o.flush();
            return bos.toByteArray();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static CpAbe.PublicKey decodePublicKey(byte[] data) {
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(data));
            CpAbe.PublicKey pk = new CpAbe.PublicKey();
            pk.pairingParams = in.readUTF();
            pk.g = readBytes(in);
            pk.h = readBytes(in);
            pk.eggAlpha = readBytes(in);
            int n = in.readInt();
            pk.universe = new String[n];
            pk.T = new byte[n][];
            for (int i = 0; i < n; i++) {
                pk.universe[i] = in.readUTF();
                pk.T[i] = readBytes(in);
            }
            return pk;
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    // ---- MasterKey ------------------------------------------------------

    public static byte[] encodeMasterKey(CpAbe.MasterKey mk) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream o = new DataOutputStream(bos);
            writeBytes(o, mk.alpha);
            writeBytes(o, mk.beta);
            o.writeInt(mk.universe.length);
            for (int i = 0; i < mk.universe.length; i++) {
                o.writeUTF(mk.universe[i]);
                writeBytes(o, mk.t[i]);
            }
            o.flush();
            return bos.toByteArray();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static CpAbe.MasterKey decodeMasterKey(byte[] data) {
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(data));
            CpAbe.MasterKey mk = new CpAbe.MasterKey();
            mk.alpha = readBytes(in);
            mk.beta = readBytes(in);
            int n = in.readInt();
            mk.universe = new String[n];
            mk.t = new byte[n][];
            for (int i = 0; i < n; i++) {
                mk.universe[i] = in.readUTF();
                mk.t[i] = readBytes(in);
            }
            return mk;
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    // ---- SecretKey ------------------------------------------------------

    public static byte[] encodeSecretKey(CpAbe.SecretKey sk) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream o = new DataOutputStream(bos);
            writeBytes(o, sk.D);
            o.writeInt(sk.attributes.length);
            for (int i = 0; i < sk.attributes.length; i++) {
                o.writeUTF(sk.attributes[i]);
                writeBytes(o, sk.Dj[i]);
            }
            o.flush();
            return bos.toByteArray();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static CpAbe.SecretKey decodeSecretKey(byte[] data) {
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(data));
            CpAbe.SecretKey sk = new CpAbe.SecretKey();
            sk.D = readBytes(in);
            int n = in.readInt();
            sk.attributes = new String[n];
            sk.Dj = new byte[n][];
            for (int i = 0; i < n; i++) {
                sk.attributes[i] = in.readUTF();
                sk.Dj[i] = readBytes(in);
            }
            return sk;
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    // ---- Ciphertext -----------------------------------------------------

    public static byte[] encodeCiphertext(CpAbe.Ciphertext ct) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream o = new DataOutputStream(bos);
            o.writeUTF(ct.policy);
            writeBytes(o, ct.C);
            o.writeInt(ct.leafAttr.length);
            for (int i = 0; i < ct.leafAttr.length; i++) {
                o.writeUTF(ct.leafAttr[i]);
                writeBytes(o, ct.Cy[i]);
            }
            o.flush();
            return bos.toByteArray();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static CpAbe.Ciphertext decodeCiphertext(byte[] data) {
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(data));
            CpAbe.Ciphertext ct = new CpAbe.Ciphertext();
            ct.policy = in.readUTF();
            ct.C = readBytes(in);
            int n = in.readInt();
            ct.leafAttr = new String[n];
            ct.Cy = new byte[n][];
            for (int i = 0; i < n; i++) {
                ct.leafAttr[i] = in.readUTF();
                ct.Cy[i] = readBytes(in);
            }
            return ct;
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
