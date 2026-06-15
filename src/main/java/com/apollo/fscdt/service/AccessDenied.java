package com.apollo.fscdt.service;

/** Thrown when a user's attributes do not satisfy an object's access policy. */
public class AccessDenied extends RuntimeException {
    public AccessDenied(String message) {
        super(message);
    }
}
