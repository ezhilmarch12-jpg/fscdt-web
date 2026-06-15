package com.apollo.fscdt.service;

import com.apollo.fscdt.dao.Db;

import java.util.Arrays;
import java.util.List;

/**
 * Singleton wiring of the FSCDT entities, initialised once at web-app startup.
 * The attribute universe, cloud names and the default policy are defined here
 * (and can be moved to a properties file / DB table for a real deployment).
 */
public final class SystemContext {

    private static SystemContext INSTANCE;

    public final List<String> universe;
    public final List<String> clouds;
    public final String defaultPolicy;

    public final KeyAuthorityService keyAuthority;
    public final CloudStorageService storage;
    public final DataOwnerService dataOwner;
    public final DataUserService dataUser;
    public final AttackerService attacker;

    private SystemContext() {
        Db.init();
        this.universe = Arrays.asList(
                "role:doctor", "role:nurse",
                "dept:cardiology", "dept:oncology",
                "level:senior", "level:junior",
                "group:hospitalA");
        this.clouds = Arrays.asList("cloud-east", "cloud-west");
        this.defaultPolicy =
                "AND(group:hospitalA, OR(AND(role:doctor, dept:cardiology), level:senior))";

        this.keyAuthority = new KeyAuthorityService(universe);
        this.storage = new CloudStorageService();
        this.dataOwner = new DataOwnerService(keyAuthority, storage);
        this.dataUser = new DataUserService(keyAuthority, storage);
        this.attacker = new AttackerService(keyAuthority, storage);
    }

    public static synchronized SystemContext get() {
        if (INSTANCE == null) {
            INSTANCE = new SystemContext();
        }
        return INSTANCE;
    }
}
