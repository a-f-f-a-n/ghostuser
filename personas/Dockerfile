FROM mcr.microsoft.com/playwright:v1.65.2-noble
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm install --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && mkdir -p /data/artifacts && chmod 777 /data/artifacts
ENV ARTIFACTS_DIR=/data/artifacts
EXPOSE 8091
CMD ["node", "dist/index.js", "serve", "--port", "8091"]
