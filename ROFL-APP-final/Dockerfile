FROM node:20-alpine

LABEL org.opencontainers.image.title="DAO AI ROFL App"
LABEL org.opencontainers.image.description="Confidential identity linking for DAO AI with TEE attestation"
LABEL org.opencontainers.image.version="2.0.0"

RUN apk add --no-cache ca-certificates curl

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev 2>&1

COPY src/ ./src/

ENV NODE_ENV=production
ENV PORT=8080
ENV ROFL_MODE=enclave
ENV ROFL_TEE_TYPE=tdx

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:8080/health || exit 1

USER node

CMD ["node", "src/main.js"]
