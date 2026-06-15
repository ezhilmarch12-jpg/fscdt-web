package com.apollo.fscdt.dao;

import java.io.InputStream;
import java.sql.Connection;
import java.sql.DriverManager;
import java.util.Properties;

/**
 * MySQL 5.7 connection factory. Reads {@code db.properties} from the classpath
 * (src/main/resources). The MySQL 5.7 JDBC driver
 * ({@code com.mysql.jdbc.Driver}) is provided by the mysql-connector-java
 * dependency and loaded at runtime.
 */
public final class Db {

    private static String url;
    private static String user;
    private static String pass;
    private static boolean initialised = false;

    private Db() {
    }

    public static synchronized void init() {
        if (initialised) {
            return;
        }
        try (InputStream in = Db.class.getClassLoader().getResourceAsStream("db.properties")) {
            Properties p = new Properties();
            if (in != null) {
                p.load(in);
            }
            url = p.getProperty("db.url",
                    "jdbc:mysql://localhost:3306/fscdt?useSSL=false&serverTimezone=UTC");
            user = p.getProperty("db.user", "root");
            pass = p.getProperty("db.password", "root");
            try {
                Class.forName("com.mysql.jdbc.Driver");
            } catch (ClassNotFoundException ex) {
                Class.forName("com.mysql.cj.jdbc.Driver"); // newer connector fallback
            }
            initialised = true;
        } catch (Exception e) {
            throw new RuntimeException("DB init failed", e);
        }
    }

    public static Connection getConnection() {
        if (!initialised) {
            init();
        }
        try {
            return DriverManager.getConnection(url, user, pass);
        } catch (Exception e) {
            throw new RuntimeException("cannot open DB connection", e);
        }
    }
}
