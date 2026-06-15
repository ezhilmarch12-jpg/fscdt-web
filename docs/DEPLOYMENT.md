# FSCDT — Deployment Guide

Target environment: Windows 10, Intel i7, 8 GB RAM, 500 GB storage. Tools:
NetBeans 8.0, Apache Tomcat, JProfiler, MySQL 5.7, Jelastic.

---

## 0. Prerequisites

- **JDK 8** (NetBeans 8.0 ships with it). The project targets Java 1.8.
- **Apache Maven** (bundled inside NetBeans 8.0, or install standalone).
- **Apache Tomcat 8.5 or 9** (uses `javax.servlet`, which this project targets).
- **MySQL 5.7** running locally on port 3306.
- Internet access on first build so Maven can download JPBC, the MySQL
  connector, and the servlet API from Maven Central.

---

## 1. Set up MySQL 5.7

1. Start MySQL and log in: `mysql -u root -p`
2. Load the schema:
   ```
   mysql -u root -p < sql\schema.sql
   ```
   This creates the `fscdt` database and the `accounts`, `groups`,
   `system_keys`, and `stored_objects` tables.
3. Edit `src/main/resources/db.properties` with your credentials:
   ```
   db.url=jdbc:mysql://localhost:3306/fscdt?useSSL=false&serverTimezone=UTC
   db.user=root
   db.password=YOUR_PASSWORD
   ```

---

## 2. Open and build in NetBeans 8.0

1. **File ▸ Open Project** and select the `fscdt-web` folder. NetBeans detects
   the `pom.xml` and opens it as a Maven web application.
2. First open triggers a dependency download (JPBC, MySQL connector, JSTL).
3. **Right-click the project ▸ Clean and Build.** This runs `mvn package` and
   produces `target/fscdt.war`.

From the command line the equivalent is:
```
mvn clean package
```

---

## 3. Run on Apache Tomcat

**From NetBeans:** add your Tomcat server under **Tools ▸ Servers**, then
right-click the project ▸ **Run**. NetBeans deploys the WAR and opens the app.

**Manually:** copy `target/fscdt.war` into `TOMCAT_HOME/webapps/`, start Tomcat
(`bin\startup.bat`), then browse to:
```
http://localhost:8080/fscdt/
```

On first startup the Key Authority generates the CP-ABE parameters and master
key (a few seconds) and stores them in `system_keys`. Watch
`TOMCAT_HOME/logs/catalina.out` for `FSCDT system initialised`.

### Try it
1. Register a **Data Owner** with attributes e.g. `role:doctor`,
   `dept:cardiology`, `group:hospitalA`.
2. Log in, upload a file under the default policy → it is encrypted locally and
   stored on `cloud-east`.
3. Register a **Data User** whose attributes satisfy the policy → they can
   decrypt. Register another whose attributes do not → **access denied**.
4. **Migrate** the object `cloud-east → cloud-west`; decryption still works,
   proving the ciphertext moved intact.
5. Click **Attack** to run the adversary harness (all surfaces should be
   BLOCKED).

---

## 4. Profile with JProfiler

1. Install JProfiler and its IDE/agent integration.
2. Easiest path: **JProfiler ▸ Session ▸ Integrate an application server ▸
   Apache Tomcat.** Point it at your Tomcat install; JProfiler rewrites the
   startup script to add the `-agentpath:` profiling agent.
3. Start Tomcat through JProfiler (or via the generated script).
4. Exercise the app (upload / decrypt / migrate) and record:
   - **CPU views** — hotspots in `CpAbe.encrypt` / `decrypt` (the pairing and
     `powZn` calls dominate, as expected for pairing-based crypto).
   - **Telemetry** — heap and GC while handling large `video` uploads.
   - **Method statistics** — per-operation latency for your results chapter.

This is where the laptop's i7 / 8 GB profile matters: report encrypt/decrypt
timings and memory under your standard load.

---

## 5. Deploy to Jelastic

1. Create a Jelastic environment with a **Tomcat** node and a **MySQL 5.7**
   node (or import `manifest.jps` via **Import ▸ JPS** to provision both).
2. If you imported the manifest: upload `sql/schema.sql` to the MySQL node's
   `/tmp/schema.sql` (File Manager or SFTP) before the install step that loads
   it, or run it afterwards from the node's web SSH.
3. Otherwise, manually: create the `fscdt` database on the MySQL node, run
   `schema.sql`, and set the app node's `db.properties` (or edit it inside the
   deployed `webapps/fscdt/WEB-INF/classes/`).
4. **Deploy** `target/fscdt.war` to the Tomcat node (Jelastic dashboard ▸
   Deployment Manager ▸ upload ▸ deploy to environment). Context path `/fscdt`.
5. Open the environment URL: `http://<env>.<provider-domain>/fscdt/`.

Point `db.url` at the MySQL node's internal address (the manifest does this
automatically). Restart the Tomcat node after changing `db.properties`.

---

## Troubleshooting

- **`ClassNotFoundException: com.mysql.jdbc.Driver`** — the MySQL connector
  didn't make it into the WAR; confirm the `mysql-connector-java` dependency
  resolved and rebuild.
- **`Access denied for user`** — fix `db.properties`.
- **`Table 'fscdt.system_keys' doesn't exist`** — run `schema.sql`.
- **Changed the attribute universe and keys look wrong** — delete the row in
  `system_keys` (`DELETE FROM system_keys;`) so new ABE keys are generated, then
  re-register users (old secret keys won't match new parameters).
- **Slow first request** — one-time Type A parameter generation; subsequent
  requests reuse the stored parameters.
