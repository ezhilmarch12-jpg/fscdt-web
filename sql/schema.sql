-- FSCDT schema for MySQL 5.7
-- Run:  mysql -u root -p < schema.sql

CREATE DATABASE IF NOT EXISTS fscdt
  DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE fscdt;

-- Registered data owners / data users
CREATE TABLE IF NOT EXISTS accounts (
  username        VARCHAR(64)  NOT NULL,
  email           VARCHAR(190),
  group_name      VARCHAR(96),
  role            VARCHAR(16)  NOT NULL,
  attributes      TEXT,                 -- comma-separated attribute list
  pw_hash         VARBINARY(64) NOT NULL,
  pw_salt         VARBINARY(32) NOT NULL,
  credential_tag  VARBINARY(64) NOT NULL,
  PRIMARY KEY (username),
  KEY idx_group (group_name)
) ENGINE=InnoDB;

-- Groups and their (authority-held) group key.  `groups` is quoted because it
-- is a reserved word in MySQL.
CREATE TABLE IF NOT EXISTS `groups` (
  name        VARCHAR(96)  NOT NULL,
  group_key   VARBINARY(64) NOT NULL,
  PRIMARY KEY (name)
) ENGINE=InnoDB;

-- Single-row store for the Key Authority's CP-ABE keys + HMAC key
CREATE TABLE IF NOT EXISTS system_keys (
  id          INT          NOT NULL,
  public_key  LONGBLOB     NOT NULL,
  master_key  LONGBLOB     NOT NULL,
  mac_key     VARBINARY(64) NOT NULL,
  PRIMARY KEY (id)
) ENGINE=InnoDB;

-- Encrypted objects, partitioned by cloud_name.  Migration copies a row's
-- ciphertext bytes verbatim from one cloud to another.
CREATE TABLE IF NOT EXISTS stored_objects (
  object_id       VARCHAR(48)  NOT NULL,
  cloud_name      VARCHAR(48)  NOT NULL,
  owner_id        VARCHAR(64)  NOT NULL,
  filename        VARCHAR(255) NOT NULL,
  mime            VARCHAR(32)  NOT NULL,
  policy          TEXT         NOT NULL,
  abe_ct          LONGBLOB     NOT NULL,   -- CP-ABE KEM ciphertext (protects AES key)
  payload         LONGBLOB     NOT NULL,   -- AES-256-GCM blob (iv||ct||tag)
  provenance_tag  VARBINARY(64) NOT NULL,  -- HMAC over the object header
  PRIMARY KEY (object_id, cloud_name),
  KEY idx_cloud (cloud_name)
) ENGINE=InnoDB;
