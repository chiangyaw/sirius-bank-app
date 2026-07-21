#!/bin/sh
# Tomcat setenv.sh — sourced by catalina.sh at startup. Installed to
# /usr/local/tomcat/bin/setenv.sh by ../install.sh.
#
# Points the Sirius Bank API at the LOCAL Postgres on this VM. These JVM system
# properties override the values baked into the WAR's application.properties
# (Spring resolves ${db.*} placeholders from system properties first), so we do
# NOT rebuild the WAR to change the DB target — the same reason the container's
# entrypoint could override via env. DEMO ONLY; creds are weak by design and
# match services/db/init/01-seed.sql.
export CATALINA_OPTS="${CATALINA_OPTS:-} \
  -Ddb.url=jdbc:postgresql://127.0.0.1:5432/siriusbank \
  -Ddb.username=bankapp \
  -Ddb.password=SuperSecretDbPass!2024"
