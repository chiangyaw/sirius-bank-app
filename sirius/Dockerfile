# sirius — AI attacker + C2 exfil listener. DEMO ONLY.
FROM node:20-slim

# curl: handy for manual C2 pokes; ca-certificates for HTTPS to the Anthropic API.
RUN apt-get update && \
    apt-get install -y --no-install-recommends curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install deps first for layer caching.
COPY package.json ./
RUN npm install --omit=dev

COPY src ./src

# Loot landing directory for the C2 listener.
RUN mkdir -p /data/loot

# Default to the attacker; the K8s Job overrides args, the c2 Deployment runs "c2".
ENTRYPOINT ["node", "src/index.js"]
CMD ["attack"]
