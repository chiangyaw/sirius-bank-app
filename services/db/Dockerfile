# Sirius Bank customer database (container build).
# Postgres 15. The schema/seed is baked in; the per-scenario values (random DB
# credentials, VIP victim, flags) arrive as env vars at start-up, so the same
# image produces a different goal on every deployment. LAB ONLY — fictional data.
FROM postgres:15

# Shared SQL (also used by the Linux and Windows installers).
COPY sql/ /sirius-sql/

# Runs once on an empty data dir: seed + scenario.
COPY init/ /docker-entrypoint-initdb.d/

# Wrapper: plants the DB flag file, hands the scenario to the init script via a
# short-lived file, then scrubs scenario secrets from the server's environment.
COPY sirius-entrypoint.sh /usr/local/bin/sirius-entrypoint.sh
RUN chmod +x /usr/local/bin/sirius-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/sirius-entrypoint.sh"]
CMD ["postgres"]
