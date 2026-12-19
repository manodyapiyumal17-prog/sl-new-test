FROM node:20-bookworm-slim

WORKDIR /app

# better-sqlite3 uses a native binding; keep the build toolchain in the image
# so installs also work on hosts without a matching prebuilt binary.
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*

COPY package*.json ./
RUN npm ci --omit=dev

COPY server.js db.js ./
COPY public ./public

ENV NODE_ENV=production
ENV PORT=3000
ENV DB_PATH=/data/ceyloncafe.sqlite
RUN mkdir -p /data && chown -R node:node /app /data
USER node

VOLUME ["/data"]
EXPOSE 3000
CMD ["node", "server.js"]
