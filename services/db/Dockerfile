# Sirius Bank customer database. Postgres 15 with the demo seed baked in so the
# crown-jewel data ships inside the image. DEMO ONLY — fictional data.
FROM postgres:15

# *.sql / *.sh in this directory run automatically on first init, in name order.
COPY init/ /docker-entrypoint-initdb.d/
