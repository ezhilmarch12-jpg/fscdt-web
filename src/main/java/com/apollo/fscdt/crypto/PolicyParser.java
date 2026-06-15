package com.apollo.fscdt.crypto;

import java.util.ArrayList;
import java.util.List;

/**
 * Parses a compact S-expression access policy into an {@link AccessTree.Node}.
 *
 * <pre>
 *   attribute            : a bare token, e.g.  role:doctor
 *   AND(c1, c2, ...)     : k-of-k threshold gate
 *   OR(c1, c2, ...)      : 1-of-n threshold gate
 *   THRESHOLD(k; c1, c2) : explicit k-of-n gate
 * </pre>
 *
 * Example:
 * {@code AND(group:hA, OR(AND(role:doctor, dept:cardiology), level:senior))}
 */
public final class PolicyParser {

    private final String src;
    private int pos;

    private PolicyParser(String src) {
        this.src = src;
        this.pos = 0;
    }

    public static AccessTree.Node parse(String policy) {
        PolicyParser p = new PolicyParser(policy.trim());
        AccessTree.Node node = p.parseNode();
        p.skipWs();
        if (p.pos != p.src.length()) {
            throw new IllegalArgumentException("trailing characters in policy at " + p.pos);
        }
        return node;
    }

    private AccessTree.Node parseNode() {
        skipWs();
        String word = readWord();
        skipWs();
        if (pos < src.length() && src.charAt(pos) == '(') {
            String op = word.toUpperCase();
            pos++; // consume '('
            int k = -1;
            if (op.equals("THRESHOLD")) {
                skipWs();
                StringBuilder num = new StringBuilder();
                while (pos < src.length() && Character.isDigit(src.charAt(pos))) {
                    num.append(src.charAt(pos++));
                }
                skipWs();
                if (pos >= src.length() || src.charAt(pos) != ';') {
                    throw new IllegalArgumentException("THRESHOLD expects 'k;' prefix");
                }
                pos++; // consume ';'
                k = Integer.parseInt(num.toString());
            }
            List<AccessTree.Node> children = new ArrayList<AccessTree.Node>();
            while (true) {
                children.add(parseNode());
                skipWs();
                if (pos >= src.length()) {
                    throw new IllegalArgumentException("unclosed '(' in policy");
                }
                char ch = src.charAt(pos);
                if (ch == ',') {
                    pos++;
                    continue;
                }
                if (ch == ')') {
                    pos++;
                    break;
                }
                throw new IllegalArgumentException("expected ',' or ')' at " + pos);
            }
            AccessTree.Node[] arr = children.toArray(new AccessTree.Node[0]);
            if (op.equals("AND")) {
                return AccessTree.and(arr);
            } else if (op.equals("OR")) {
                return AccessTree.or(arr);
            } else if (op.equals("THRESHOLD")) {
                return AccessTree.threshold(k, arr);
            }
            throw new IllegalArgumentException("unknown op '" + op + "'");
        }
        // plain attribute leaf
        if (word.isEmpty()) {
            throw new IllegalArgumentException("empty attribute at " + pos);
        }
        return AccessTree.attribute(word);
    }

    private String readWord() {
        skipWs();
        int start = pos;
        while (pos < src.length()) {
            char ch = src.charAt(pos);
            if (ch == '(' || ch == ')' || ch == ',' || ch == ';' || Character.isWhitespace(ch)) {
                break;
            }
            pos++;
        }
        return src.substring(start, pos);
    }

    private void skipWs() {
        while (pos < src.length() && Character.isWhitespace(src.charAt(pos))) {
            pos++;
        }
    }
}
