package com.apollo.fscdt.crypto;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.jpbc.PairingParameters;
import it.unisa.dia.gas.jpbc.PairingParametersGenerator;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import it.unisa.dia.gas.plaf.jpbc.pairing.a.TypeACurveGenerator;
import it.unisa.dia.gas.plaf.jpbc.pairing.parameters.PropertiesParameters;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Ciphertext-Policy Attribute-Based Encryption for FSCDT.
 *
 * <p>Small-universe construction in the style of Bethencourt-Sahai-Waters,
 * instantiated over the symmetric (Type A) bilinear pairing provided by JPBC.
 * Each attribute {@code j} in a fixed universe is bound to a master scalar
 * {@code t_j} with public {@code T_j = g^{t_j}}. The defining identity is</p>
 *
 * <pre>
 *   e(C_y, D_j) = e( g^{t_j * lambda} , g^{r / t_j} ) = e(g,g)^{r * lambda}
 * </pre>
 *
 * <p>so {@code t_j} cancels and the access-tree shares recombine in the
 * exponent of GT. Per-user randomness {@code r} makes the scheme
 * <b>collusion resistant</b>: components from different user keys do not mix.</p>
 *
 * <p>The encapsulated key is {@code K = e(g,g)^{alpha*s}} (a KEM); callers feed
 * {@code K.toBytes()} through {@link CryptoUtil#kdf} to obtain a symmetric key
 * for AES-256-GCM, giving hybrid encryption for arbitrary-size payloads.</p>
 */
public final class CpAbe {

    private CpAbe() {
    }

    // ---- containers -----------------------------------------------------

    /** Public parameters; carries the pairing definition so it is self-describing. */
    public static final class PublicKey {
        public String pairingParams;     // serialized Type A parameters
        public byte[] g;                 // generator (G1)
        public byte[] h;                 // g^beta
        public byte[] eggAlpha;          // e(g,g)^alpha (GT)
        public String[] universe;        // attribute universe
        public byte[][] T;               // T[i] = g^{t_universe[i]}

        private transient Pairing pairing;
        private transient Element gE, hE, eggE;
        private transient Map<String, Element> Te;

        public Pairing pairing() {
            if (pairing == null) {
                pairing = CpAbe.pairingFromParams(pairingParams);
            }
            return pairing;
        }

        public Element gE() {
            if (gE == null) {
                gE = pairing().getG1().newElementFromBytes(g).getImmutable();
            }
            return gE;
        }

        public Element hE() {
            if (hE == null) {
                hE = pairing().getG1().newElementFromBytes(h).getImmutable();
            }
            return hE;
        }

        public Element eggE() {
            if (eggE == null) {
                eggE = pairing().getGT().newElementFromBytes(eggAlpha).getImmutable();
            }
            return eggE;
        }

        public Element T(String attr) {
            if (Te == null) {
                Te = new HashMap<String, Element>();
                for (int i = 0; i < universe.length; i++) {
                    Te.put(universe[i],
                            pairing().getG1().newElementFromBytes(T[i]).getImmutable());
                }
            }
            return Te.get(attr);
        }

        public BigInteger order() {
            return pairing().getZr().getOrder();
        }
    }

    /** Master key, held only by the Key Authority. */
    public static final class MasterKey {
        public byte[] alpha;
        public byte[] beta;
        public String[] universe;
        public byte[][] t;               // t[i] = t_universe[i] (Zr)
    }

    /** User secret key, bound to an attribute set and a fresh randomness r. */
    public static final class SecretKey {
        public byte[] D;                 // g^{(alpha+r)/beta}
        public String[] attributes;
        public byte[][] Dj;              // Dj[i] = g^{r / t_attributes[i]}
    }

    /** CP-ABE KEM ciphertext (protects an AES key, never the payload itself). */
    public static final class Ciphertext {
        public String policy;            // S-expression access policy
        public byte[] C;                 // g^{beta s}
        public String[] leafAttr;        // attribute per leaf id
        public byte[][] Cy;              // Cy[leafId] = T_{attr}^{lambda}
    }

    public static final class Keys {
        public PublicKey pk;
        public MasterKey mk;
    }

    // ---- pairing helpers ------------------------------------------------

    public static PairingParameters generateParams() {
        PairingParametersGenerator<?> gen = new TypeACurveGenerator(160, 512);
        return gen.generate();
    }

    public static Pairing pairingFromParams(String params) {
        try {
            PropertiesParameters pp = new PropertiesParameters();
            pp.load(new ByteArrayInputStream(params.getBytes("UTF-8")));
            return PairingFactory.getPairing(pp);
        } catch (Exception e) {
            throw new RuntimeException("cannot rebuild pairing", e);
        }
    }

    // ---- scheme ---------------------------------------------------------

    public static Keys setup(List<String> universe) {
        PairingParameters params = generateParams();
        Pairing pairing = PairingFactory.getPairing(params);

        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element alpha = pairing.getZr().newRandomElement().getImmutable();
        Element beta = pairing.getZr().newRandomElement().getImmutable();
        Element eggAlpha = pairing.pairing(g, g).powZn(alpha).getImmutable();
        Element h = g.powZn(beta).getImmutable();

        PublicKey pk = new PublicKey();
        pk.pairingParams = params.toString();
        pk.g = g.toBytes();
        pk.h = h.toBytes();
        pk.eggAlpha = eggAlpha.toBytes();
        pk.universe = universe.toArray(new String[0]);
        pk.T = new byte[pk.universe.length][];

        MasterKey mk = new MasterKey();
        mk.alpha = alpha.toBytes();
        mk.beta = beta.toBytes();
        mk.universe = pk.universe;
        mk.t = new byte[pk.universe.length][];

        for (int i = 0; i < pk.universe.length; i++) {
            Element tj = pairing.getZr().newRandomElement().getImmutable();
            mk.t[i] = tj.toBytes();
            pk.T[i] = g.powZn(tj).getImmutable().toBytes();
        }

        Keys keys = new Keys();
        keys.pk = pk;
        keys.mk = mk;
        return keys;
    }

    public static SecretKey keygen(PublicKey pk, MasterKey mk, List<String> attributes) {
        Pairing pairing = pk.pairing();
        Element g = pk.gE();
        Element alpha = pairing.getZr().newElementFromBytes(mk.alpha).getImmutable();
        Element beta = pairing.getZr().newElementFromBytes(mk.beta).getImmutable();
        Element r = pairing.getZr().newRandomElement().getImmutable();

        // D = g^{(alpha + r)/beta}
        Element exp = alpha.duplicate().add(r).div(beta);
        SecretKey sk = new SecretKey();
        sk.D = g.powZn(exp).getImmutable().toBytes();
        sk.attributes = attributes.toArray(new String[0]);
        sk.Dj = new byte[sk.attributes.length][];

        Map<String, Element> tMap = new HashMap<String, Element>();
        for (int i = 0; i < mk.universe.length; i++) {
            tMap.put(mk.universe[i],
                    pairing.getZr().newElementFromBytes(mk.t[i]).getImmutable());
        }
        for (int i = 0; i < sk.attributes.length; i++) {
            Element tj = tMap.get(sk.attributes[i]);
            if (tj == null) {
                throw new IllegalArgumentException("attribute not in universe: " + sk.attributes[i]);
            }
            // Dj = g^{r / t_j}
            Element e = r.duplicate().div(tj);
            sk.Dj[i] = g.powZn(e).getImmutable().toBytes();
        }
        return sk;
    }

    /** Result of {@link #encrypt}: the ciphertext plus the GT key to be KDF'd. */
    public static final class EncResult {
        public Ciphertext ct;
        public Element K;   // GT key = e(g,g)^{alpha s}
    }

    public static EncResult encrypt(PublicKey pk, String policy) {
        Pairing pairing = pk.pairing();
        BigInteger p = pk.order();

        AccessTree.Node root = PolicyParser.parse(policy);
        List<AccessTree.Node> leaves = AccessTree.enumerateLeaves(root);

        Element s = pairing.getZr().newRandomElement().getImmutable();
        BigInteger sBig = s.toBigInteger();
        BigInteger[] shares = AccessTree.share(root, sBig, p);

        Ciphertext ct = new Ciphertext();
        ct.policy = policy;
        ct.C = pk.hE().powZn(s).getImmutable().toBytes();  // h^s = g^{beta s}
        ct.leafAttr = new String[leaves.size()];
        ct.Cy = new byte[leaves.size()][];

        for (AccessTree.Node leaf : leaves) {
            int id = (int) leaf.leafId;
            ct.leafAttr[id] = leaf.attr;
            Element lambda = pairing.getZr().newElement(shares[id]).getImmutable();
            Element Tj = pk.T(leaf.attr);
            if (Tj == null) {
                throw new IllegalArgumentException("attribute not in universe: " + leaf.attr);
            }
            ct.Cy[id] = Tj.powZn(lambda).getImmutable().toBytes();
        }

        EncResult res = new EncResult();
        res.ct = ct;
        res.K = pk.eggE().powZn(s).getImmutable(); // e(g,g)^{alpha s}
        return res;
    }

    /**
     * Decrypt the KEM ciphertext. Returns the GT key {@code K} when the user's
     * attributes satisfy the policy, or {@code null} when access is denied.
     */
    public static Element decrypt(PublicKey pk, SecretKey sk, Ciphertext ct) {
        Pairing pairing = pk.pairing();
        BigInteger p = pk.order();

        AccessTree.Node root = PolicyParser.parse(ct.policy);
        List<AccessTree.Node> leaves = AccessTree.enumerateLeaves(root);

        // user's attribute -> D_j element
        Map<String, Element> djMap = new HashMap<String, Element>();
        for (int i = 0; i < sk.attributes.length; i++) {
            djMap.put(sk.attributes[i],
                    pairing.getG1().newElementFromBytes(sk.Dj[i]).getImmutable());
        }

        // leaf value e(C_y, D_j) = e(g,g)^{r*lambda} when the user holds the attr
        Element[] leafVal = new Element[leaves.size()];
        for (AccessTree.Node leaf : leaves) {
            int id = (int) leaf.leafId;
            Element dj = djMap.get(leaf.attr);
            if (dj != null) {
                Element cy = pairing.getG1().newElementFromBytes(ct.Cy[id]).getImmutable();
                leafVal[id] = pairing.pairing(cy, dj).getImmutable();
            }
        }

        Element A = decryptNode(root, leafVal, p, pairing);
        if (A == null) {
            return null; // attributes do not satisfy policy
        }
        Element D = pairing.getG1().newElementFromBytes(sk.D).getImmutable();
        Element C = pairing.getG1().newElementFromBytes(ct.C).getImmutable();
        Element eCD = pairing.pairing(C, D).getImmutable(); // e(g,g)^{s(alpha+r)}
        // K = eCD / A = e(g,g)^{alpha s}
        return eCD.duplicate().mul(A.duplicate().invert()).getImmutable();
    }

    private static Element decryptNode(AccessTree.Node node, Element[] leafVal,
                                       BigInteger p, Pairing pairing) {
        if (node.isLeaf()) {
            return leafVal[(int) node.leafId];
        }
        List<int[]> idxOrder = new ArrayList<int[]>();
        List<Element> vals = new ArrayList<Element>();
        for (AccessTree.Node child : node.children) {
            Element v = decryptNode(child, leafVal, p, pairing);
            if (v != null) {
                idxOrder.add(new int[]{child.index});
                vals.add(v);
            }
            if (vals.size() >= node.threshold) {
                break;
            }
        }
        if (vals.size() < node.threshold) {
            return null;
        }
        List<Integer> indices = new ArrayList<Integer>();
        for (int[] arr : idxOrder) {
            indices.add(arr[0]);
        }
        Element result = null;
        for (int i = 0; i < node.threshold; i++) {
            BigInteger coeff = AccessTree.lagrangeAtZero(indices.get(i), indices, p);
            Element term = vals.get(i).duplicate()
                    .powZn(pairing.getZr().newElement(coeff));
            result = (result == null) ? term : result.mul(term);
        }
        return result.getImmutable();
    }
}
