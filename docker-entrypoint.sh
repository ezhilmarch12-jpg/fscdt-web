#!/bin/bash
# Writes db.properties from environment variables injected by the cloud platform,
# then hands off to the standard Tomcat startup.
set -e

# Railway / Render / Fly.io all inject MYSQLHOST, MYSQLPORT, MYSQLDATABASE,
# MYSQLUSER, MYSQLPASSWORD.  Fall back to the explicit DB_* vars if set.
DB_HOST="${MYSQLHOST:-${DB_HOST:-localhost}}"
DB_PORT="${MYSQLPORT:-${DB_PORT:-3306}}"
DB_NAME="${MYSQLDATABASE:-${DB_NAME:-fscdt}}"
DB_USER="${MYSQLUSER:-${DB_USER:-root}}"
DB_PASS="${MYSQLPASSWORD:-${DB_PASS:-root}}"

# Wait until MySQL is reachable (Railway takes a few seconds to start the db node)
echo "Waiting for MySQL at ${DB_HOST}:${DB_PORT}..."
for i in $(seq 1 30); do
  if java -cp /usr/local/tomcat/webapps/ROOT/WEB-INF/lib/mysql-connector-java-*.jar \
       com.mysql.jdbc.Driver 2>/dev/null || \
     nc -z "${DB_HOST}" "${DB_PORT}" 2>/dev/null; then
    echo "MySQL port open."
    break
  fi
  sleep 2
done

# Write the properties file into the exploded webapp
PROPS_DIR="/usr/local/tomcat/webapps/ROOT/WEB-INF/classes"
mkdir -p "${PROPS_DIR}"
cat > "${PROPS_DIR}/db.properties" <<EOF
db.url=jdbc:mysql://${DB_HOST}:${DB_PORT}/${DB_NAME}?useSSL=false&serverTimezone=UTC&allowPublicKeyRetrieval=true&autoReconnect=true
db.user=${DB_USER}
db.password=${DB_PASS}
EOF
echo "db.properties written → ${DB_HOST}:${DB_PORT}/${DB_NAME} as ${DB_USER}"

# Run the schema if INIT_DB=1 (set this on first deploy only)
if [ "${INIT_DB}" = "1" ]; then
  echo "Running schema.sql..."
  # Use the mysql client if available, otherwise skip (Railway runs schema via plugin)
  if command -v mysql &>/dev/null; then
    mysql -h"${DB_HOST}" -P"${DB_PORT}" -u"${DB_USER}" -p"${DB_PASS}" \
          "${DB_NAME}" < /app/schema.sql 2>&1 || true
  else
    echo "mysql client not found; run schema.sql manually via Railway DB console."
  fi
fi

exec catalina.sh run
