# ── Stage 1: Build the WAR with Maven ────────────────────────────────────────
FROM maven:3.8.6-openjdk-8 AS build

WORKDIR /app
COPY pom.xml .
# Download dependencies first (cached layer)
RUN mvn dependency:go-offline -B

COPY src ./src
RUN mvn clean package -DskipTests -B

# ── Stage 2: Run on Tomcat 9 ─────────────────────────────────────────────────
FROM tomcat:9.0-jdk8-openjdk

# Remove default Tomcat webapps
RUN rm -rf /usr/local/tomcat/webapps/*

# Copy the built WAR as ROOT so the app is served at /  (not /fscdt/)
COPY --from=build /app/target/fscdt.war /usr/local/tomcat/webapps/ROOT.war

# Tomcat startup script that injects db.properties from environment variables
COPY docker-entrypoint.sh /docker-entrypoint.sh
RUN chmod +x /docker-entrypoint.sh

EXPOSE 8080
ENTRYPOINT ["/docker-entrypoint.sh"]
