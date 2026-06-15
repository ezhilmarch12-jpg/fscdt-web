# FSCDT — Flexible and Secure Continuous Data Transfer

A Java web application implementing the FSCDT framework from Chapter 3: secure,
policy-controlled data storage in untrusted clouds, with cloud-to-cloud
migration that never exposes plaintext or keys.

Built for the thesis deployment environment: **Windows 10**, Intel i7, 8 GB RAM,
500 GB storage, using **NetBeans 8.0**, **Apache Tomcat**, **JProfiler**,
**MySQL 5.7**, and the **Jelastic** cloud server.

## What it does

- **Data Owner** registers, defines an attribute-based access policy, and
  encrypts documents / photos / videos **locally** before upload.
- **Key Authority** registers users, issues per-user CP-ABE secret keys bound to
  their attributes, manages groups, and signs object provenance.
- **Cloud Storage Server** holds only opaque ciphertext.
- **Cloud Service Provider** migrates objects between clouds by copying
  ciphertext **byte-for-byte** — no decryption, no re-encryption.
- **Data User** decrypts an object only if their attributes satisfy its policy.
- **Attacker** harness confirms that a curious storage server, an intercepted
  migration, and an unauthorised user all fail to recover plaintext.

## Cryptographic design

Hybrid encryption:

1. **CP-ABE** (Ciphertext-Policy Attribute-Based Encryption), small-universe
   Bethencourt–Sahai–Waters style, over a **symmetric (Type A) bilinear
   pairing** from **JPBC**. It encapsulates a fresh key
   `K = e(g,g)^{αs}` under an access tree of AND / OR / threshold gates.
   Per-user randomness `r` makes the scheme **collusion resistant**.
2. **AES-256-GCM** (JCE) seals the actual payload with a key derived from `K`
   via SHA-256, giving authenticated encryption for files of any size.

Passwords use **PBKDF2-HMAC-SHA256**; credentials, object provenance, and group
signatures use **HMAC-SHA256** with an authority-held key.

The defining identity that makes attributes recombine in the exponent:

```
e(C_y, D_j) = e( g^{t_j·λ}, g^{r/t_j} ) = e(g,g)^{r·λ}
```

## Module map

```
crypto/   AccessTree, PolicyParser, AesGcm, CryptoUtil, CpAbe, AbeCodec
model/    Account, StoredObjectRecord, MigrationReceipt
dao/      Db, AccountDao, ObjectDao, SystemKeyDao        (MySQL 5.7 via JDBC)
service/  KeyAuthorityService, CloudStorageService, DataOwnerService,
          DataUserService, AttackerService, SystemContext
web/      Startup + Register/Login/Upload/Download/Migrate/Attack/Logout servlets
webapp/   index.jsp, dashboard.jsp, css/style.css, WEB-INF/web.xml
sql/      schema.sql        manifest.jps   (Jelastic)
```

## Quick build

```
mvn clean package
```

produces `target/fscdt.war`. Create the schema with `sql/schema.sql` on MySQL
5.7, set `src/main/resources/db.properties`, and deploy the WAR to Tomcat.
Full step-by-step instructions (NetBeans 8.0, Tomcat, JProfiler, Jelastic) are
in **DEPLOYMENT.md**.

## Attribute universe & default policy (demo)

```
role:doctor  role:nurse  dept:cardiology  dept:oncology
level:senior level:junior group:hospitalA

AND(group:hospitalA, OR(AND(role:doctor, dept:cardiology), level:senior))
```

Edit `service/SystemContext.java` to change the universe, clouds, or default
policy. (Changing the universe after first run requires clearing the
`system_keys` row so new ABE keys are generated.)

## Verification status (read this)

- The **JDK-only crypto core** — AES-256-GCM round-trip + tamper detection,
  PBKDF2 verify/reject, HMAC, the policy parser, and the access-tree
  secret-sharing / Lagrange recombination — was compiled and unit-tested
  independently: **9/9 passing**. That recombination is the exact algebra
  `CpAbe` performs in the GT exponent.
- The **CP-ABE pairing layer (`CpAbe`)** is a faithful port of a reference
  implementation that was already validated end-to-end (authorised decrypt,
  unauthorised denied, collusion resistance) onto JPBC's symmetric pairing,
  where the same algebra holds.
- The **JPBC / Servlet / JDBC layers were not compiled in the build sandbox**
  because Maven Central was unreachable there. Build once in your NetBeans /
  Maven environment (`mvn package`) where the dependencies resolve normally.

## Security notes / honest limitations

- Small-universe CP-ABE: the attribute set is fixed at setup.
- The master key is persisted in MySQL so the demo survives restarts; in
  production it belongs in an HSM/KMS.
- The demo keeps the user password in the HTTP session to allow owner
  re-encryption on upload — replace with a proper credential flow for real use.
- Two clouds are modelled as partitions of one MySQL instance (`cloud_name`);
  swap `CloudStorageService` for real S3/MinIO/remote backends if desired.
- JPBC pure-Java pairings are not constant-time; this targets functional and
  academic evaluation, not production deployment.
