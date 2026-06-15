package com.apollo.fscdt.crypto;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

/**
 * Access tree for CP-ABE: threshold gates over attribute leaves.
 *
 * <p>Policy nodes are either leaves (an attribute string) or internal threshold
 * gates: AND = k-of-k, OR = 1-of-n, THRESHOLD = explicit k-of-n. The secret is
 * shared from the root downward with Shamir secret sharing over the scalar field
 * of prime order {@code p} (the pairing group order). Reconstruction during
 * decryption is performed in the exponent of GT, so raw shares stay hidden.</p>
 *
 * <p>This class is intentionally free of any pairing dependency so the
 * sharing/recombination algebra can be unit-tested in isolation.</p>
 */
public final class AccessTree {

    private static final SecureRandom RNG = new SecureRandom();

    /** A node in the access tree. */
    public static final class Node {
        public final String attr;            // non-null for leaves
        public final int threshold;          // for internal nodes
        public final List<Node> children;    // for internal nodes
        public final int index;              // 1-based position under parent
        public long leafId;                  // unique id assigned to leaves

        private Node(String attr, int threshold, List<Node> children, int index) {
            this.attr = attr;
            this.threshold = threshold;
            this.children = children;
            this.index = index;
        }

        public boolean isLeaf() {
            return attr != null;
        }

        static Node leaf(String attr, int index) {
            return new Node(attr, 1, null, index);
        }

        static Node gate(int threshold, List<Node> children, int index) {
            return new Node(null, threshold, children, index);
        }
    }

    private AccessTree() {
    }

    // ---- policy construction helpers (used by tests and PolicyParser) ----

    public static Node and(Node... kids) {
        return gate(kids.length, kids);
    }

    public static Node or(Node... kids) {
        return gate(1, kids);
    }

    public static Node threshold(int k, Node... kids) {
        return gate(k, kids);
    }

    public static Node attribute(String a) {
        return Node.leaf(a, 1);
    }

    private static Node gate(int k, Node[] kids) {
        List<Node> list = new ArrayList<Node>();
        for (int i = 0; i < kids.length; i++) {
            Node child = reindex(kids[i], i + 1);
            list.add(child);
        }
        return Node.gate(k, list, 1);
    }

    private static Node reindex(Node n, int index) {
        if (n.isLeaf()) {
            return Node.leaf(n.attr, index);
        }
        return Node.gate(n.threshold, n.children, index);
    }

    // ---- Shamir secret sharing over Z_p --------------------------------

    /**
     * Assign a leaf id to every leaf (stable, left-to-right) and return the
     * ordered list of leaves so callers can line up ciphertext components.
     */
    public static List<Node> enumerateLeaves(Node root) {
        List<Node> leaves = new ArrayList<Node>();
        long[] counter = {0};
        collect(root, leaves, counter);
        return leaves;
    }

    private static void collect(Node n, List<Node> out, long[] counter) {
        if (n.isLeaf()) {
            n.leafId = counter[0]++;
            out.add(n);
            return;
        }
        for (Node c : n.children) {
            collect(c, out, counter);
        }
    }

    /** Result of sharing: {@code shares[leafId] = lambda}. */
    public static BigInteger[] share(Node root, BigInteger secret, BigInteger p) {
        List<Node> leaves = enumerateLeaves(root);
        BigInteger[] shares = new BigInteger[leaves.size()];
        assign(root, secret.mod(p), p, shares);
        return shares;
    }

    private static void assign(Node node, BigInteger value, BigInteger p, BigInteger[] shares) {
        if (node.isLeaf()) {
            shares[(int) node.leafId] = value.mod(p);
            return;
        }
        // polynomial of degree threshold-1 with constant term = value
        BigInteger[] coeffs = new BigInteger[node.threshold];
        coeffs[0] = value.mod(p);
        for (int i = 1; i < node.threshold; i++) {
            coeffs[i] = randomBelow(p);
        }
        for (Node child : node.children) {
            BigInteger x = BigInteger.valueOf(child.index);
            assign(child, evalPoly(coeffs, x, p), p, shares);
        }
    }

    private static BigInteger evalPoly(BigInteger[] coeffs, BigInteger x, BigInteger p) {
        BigInteger acc = BigInteger.ZERO;
        for (int i = coeffs.length - 1; i >= 0; i--) {
            acc = acc.multiply(x).add(coeffs[i]).mod(p);
        }
        return acc;
    }

    /** Lagrange basis coefficient L_i(0) over {@code indices}, modulo {@code p}. */
    public static BigInteger lagrangeAtZero(int i, List<Integer> indices, BigInteger p) {
        BigInteger num = BigInteger.ONE;
        BigInteger den = BigInteger.ONE;
        BigInteger bi = BigInteger.valueOf(i);
        for (int j : indices) {
            if (j == i) {
                continue;
            }
            BigInteger bj = BigInteger.valueOf(j);
            num = num.multiply(bj.negate()).mod(p);
            den = den.multiply(bi.subtract(bj)).mod(p);
        }
        return num.multiply(den.modInverse(p)).mod(p);
    }

    public static BigInteger randomBelow(BigInteger p) {
        BigInteger r;
        do {
            r = new BigInteger(p.bitLength(), RNG);
        } while (r.compareTo(p) >= 0 || r.signum() == 0);
        return r;
    }
}
