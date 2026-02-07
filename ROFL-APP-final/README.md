# DAO AI ROFL App — Oasis M1 Milestone Submission

Confidential identity linking and verifiable reputation scoring on Oasis Sapphire, powered by ROFL (Runtime Off-chain Logic Framework) with Intel TDX TEE attestation.

---

## Quick Start

### Prerequisites
- [Oasis CLI](https://github.com/oasisprotocol/cli) v0.18.3+
- [Docker](https://www.docker.com/) (for building the container image)
- Node.js 20+ (for local development)

### Build & Deploy

```bash
# Build the Docker image
docker build -t docker.io/tmasawi/daoai-rofl-app:latest .

# Push to Docker Hub
docker push docker.io/tmasawi/daoai-rofl-app:latest

# Deploy to Oasis ROFL
oasis rofl build
oasis rofl deploy --account deployer2
```

### Run Locally (Development Mode)

```bash
npm install
node src/main.js
# Server starts at http://localhost:8080
```

---

## Deployment Details

| Item | Value |
|------|-------|
| **ROFL App ID** | `rofl1qp4fsmunh08v6hs2zmmklarjqglj7nnalgagcdag` |
| **Network** | Sapphire Mainnet |
| **Sapphire Contract** | `0xCE1CD92aa80F133cc2D0F4fe232F790288785d95` |
| **Machine ID** | `0000000000000087` |
| **Docker Image** | `docker.io/tmasawi/daoai-rofl-app:latest` |
| **TEE Type** | Intel TDX |
| **HTTPS Endpoint** | `https://p8080.m135.opf-mainnet-rofl-35.rofl.app` |
| **Explorer** | [View on Explorer](https://explorer.oasis.io/mainnet/sapphire/rofl/app/rofl1qp4fsmunh08v6hs2zmmklarjqglj7nnalgagcdag) |

---

## Folder Structure

```
ROFL-APP-final/
├── README.md              ← You are here
├── M1_OASIS_FINAL.md      ← Detailed issue-by-issue resolution document
├── rofl.yaml              ← ROFL deployment config (Oasis CLI v0.18.3)
├── compose.yaml           ← Container orchestration (referenced by rofl.yaml)
├── Dockerfile             ← Container build definition
├── package.json           ← Node.js dependencies
├── LICENSE                ← MIT License
└── src/
    ├── main.js            ← HTTP server with all API endpoints
    ├── attestation.js     ← TEE quote generation & verification
    ├── encryption.js      ← X25519 ECDH + AES-256-GCM encryption
    ├── walletVerification.js  ← Keccak-256 signature verification & wallet recovery
    ├── vendor-sha3.cjs    ← Vendored js-sha3 v0.9.3 (correct Keccak-256)
    ├── reputation.js      ← Deterministic reputation scoring
    ├── validation.js      ← Input validation & output sanitization
    └── start.js           ← Crash-proof wrapper with diagnostics
```

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | Health check with enclave identity |
| `GET` | `/info` | Enclave capabilities and TEE status |
| `GET` | `/public-key` | Get enclave's X25519 public key for client-side encryption |
| `POST` | `/generate-challenge` | Generate a challenge for wallet signing |
| `POST` | `/link-identity-encrypted` | **Primary:** End-to-end encrypted identity linking |
| `POST` | `/link-identity` | Legacy — **blocked in production** (returns 403) |
| `POST` | `/compute` | Legacy reputation computation |

---

## How It Works — Confidential Identity Linking

```
1. Client requests challenge from ROFL enclave
   └── Receives: challenge message + enclave's X25519 public key

2. Client signs challenge with their Ethereum wallet (client-side)
   └── Result: signedMessage (65-byte ECDSA signature)

3. Client encrypts (signedMessage + challenge) with enclave's public key
   └── ECDH key agreement → AES-256-GCM encryption → encrypted blob

4. Encrypted blob sent through backend to ROFL enclave
   └── Backend forwards opaque payload — CANNOT decrypt it

5. ROFL enclave decrypts and processes (inside Intel TDX TEE)
   └── Decrypts → Recovers wallet via ecrecover → Computes reputation
   └── Generates hardware-signed TEE attestation

6. Only score + attestation + wallet hash returned (no wallet address)
   └── Wallet address exists only in enclave memory, then discarded
```

**Privacy guarantee:** The wallet address is never transmitted in plaintext, never stored in a database, and never logged. The backend cannot decrypt the encrypted payload.

---

## Oasis Team Issues Resolved

| # | Issue | Status |
|---|-------|--------|
| 1 | Forgeable HMAC attestation | **RESOLVED** — Replaced with real Intel TDX TEE quote generation |
| 2 | Confidential linking not end-to-end | **RESOLVED** — X25519 encryption, wallet recovery only in enclave |
| 3 | Inconsistent build/deploy artifacts | **RESOLVED** — Single directory, compose.yaml present and correct |
| 4 | Remove neon_backup.* files | **RESOLVED** — All backup artifacts removed |

See **[M1_OASIS_FINAL.md](./M1_OASIS_FINAL.md)** for the full issue-by-issue breakdown with code references.

---

## Verification Commands

```bash
# 1. Verify ROFL app registration on Sapphire
oasis rofl show rofl1qp4fsmunh08v6hs2zmmklarjqglj7nnalgagcdag

# 2. Verify machine is running
oasis rofl machine show --deployment default --account deployer2

# 3. View container logs
oasis rofl machine logs default --account deployer2 -y

# 4. Test endpoints (after TLS cert provisioning)
curl https://p8080.m135.opf-mainnet-rofl-35.rofl.app/health
curl https://p8080.m135.opf-mainnet-rofl-35.rofl.app/info
curl https://p8080.m135.opf-mainnet-rofl-35.rofl.app/public-key

# 5. Verify artifacts consistency
cat rofl.yaml     # compose: compose.yaml ✓
cat compose.yaml  # image: docker.io/tmasawi/daoai-rofl-app:latest ✓
cat Dockerfile    # Same image build ✓
ls src/           # All 8 source files ✓
```

---

## Key Technical Decisions

- **Pure JavaScript secp256k1**: No native dependencies — ensures the ROFL enclave works without compiled modules
- **Vendored Keccak-256**: Node.js's `crypto` only has SHA3-256 (different algorithm). We vendor `js-sha3 v0.9.3` for correct Ethereum-compatible Keccak-256
- **Crash-proof wrapper** (`start.js`): Catches uncaught exceptions and starts a fallback health server — prevents container crash loops in production
- **Fail-closed attestation**: In production, if no TEE runtime is available, attestation generation throws a fatal error rather than silently generating an invalid one
- **Production encryption enforcement**: `ROFL_REQUIRE_ENCRYPTION=true` or `NODE_ENV=production` blocks the unencrypted identity linking endpoint

---

## License

MIT License — see [LICENSE](./LICENSE)
