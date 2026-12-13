FROM mcr.microsoft.com/playwright:v1.65.2-noble
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
RUN npm run build \
  && groupadd -g 10001 ghostuser \
  && useradd -u 10001 -g 10001 -m -s /bin/sh ghostuser \
  && mkdir -p /data/artifacts \
  && chown -R 10001:10001 /data/artifacts /app \
  && chmod 750 /data/artifacts
ENV HOME=/home/ghostuser ARTIFACTS_DIR=/data/artifacts
USER 10001:10001
EXPOSE 8091
CMD ["node", "dist/index.js", "serve", "--port", "8091"]
