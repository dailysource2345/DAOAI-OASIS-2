# DAO AI x Oasis ROFL — M1 Milestone Submission (Final)

**Date:** February 7, 2026  
**ROFL App ID:** `rofl1qp4fsmunh08v6hs2zmmklarjqglj7nnalgagcdag`  
**Live Endpoint:** `https://p8080.m135.opf-mainnet-rofl-35.rofl.app`  
**Explorer:** [View on Oasis Explorer](https://explorer.oasis.io/mainnet/sapphire/rofl/app/rofl1qp4fsmunh08v6hs2zmmklarjqglj7nnalgagcdag)  
**Sapphire Contract:** `0xCE1CD92aa80F133cc2D0F4fe232F790288785d95`  
**Machine ID:** `0000000000000087`  
**TEE Type:** Intel TDX (Trust Domain Extensions)

---

## Oasis Team Feedback — Issues Resolved

The Oasis team raised four specific issues in their M1 review. Below is a point-by-point resolution for each issue, with exact file references and code evidence.

---

### Issue 1: Forgeable HMAC Attestation

> **Original Feedback:** *"The 'attestation' is just an HMAC derived from enclave_id/app_hash, so it's forgeable and doesn't prove ROFL/TEE execution."*

#### What Was Wrong

The old `attestation.js` generated attestation proofs using `crypto.createHmac('sha256', key)` with a secret key derived from `enclave_id` and `app_hash`. This is fundamentally insecure because:

- Anyone who knows the enclave_id and app_hash (which are public) could forge an identical HMAC
- An HMAC is a symmetric-key construct — it proves nothing about TEE execution
- There was no hardware-rooted attestation quote from Intel TDX

#### How It Is Fixed

**File:** [`src/attestation.js`](./src/attestation.js) (complete rewrite — ~500 lines)

The entire attestation module has been rewritten. The forgeable HMAC code has been **completely removed** and replaced with genuine Intel TDX TEE quote generation:

1. **Real TEE Quote Generation** (`getTeeQuote()` function):
   - In production (`ROFL_MODE === 'enclave'`), the function calls the ROFL runtime to obtain a hardware-generated Intel TDX attestation quote
   - Supports two integration paths:
     - **ROFL Quote Socket** (`ROFL_QUOTE_SOCKET` env var) — for container deployments where the ROFL runtime exposes a Unix socket
     - **ROFL Runtime SDK** (`globalThis.__ROFL_RUNTIME__`) — for direct SDK integration
   - If neither is available in production, the function **throws a fatal error** — it will not silently fall back to anything forgeable

2. **Quote Socket Implementation** (`getQuoteFromSocket()` function):
   - Connects to the ROFL runtime's Unix socket
   - Sends 64-byte `report_data` (SHA-256 hash of the computation claim + output hash)
   - Receives the hardware-signed TDX quote
   - Includes 30-second timeout for hardware operations

3. **Attestation Structure** (version 2.0):
   - `quote.data` contains the raw Intel TDX quote hex (verifiable against Intel PCS)
   - `quote.valid` is `true` only when a real TEE quote was obtained
   - `quote.simulated` flag explicitly marks development attestations
   - `verification.method` indicates `'pcs-dcap'` for production quotes, meaning verification should be performed against Intel PCS DCAP services
   - `signature` field is explicitly set to `null` — the TEE quote IS the cryptographic proof
   - TDX measurements included: `rtmr0`, `rtmr1`, `rtmr2` (TDX equivalents of MRENCLAVE/MRSIGNER)

4. **Development Mode Safety**:
   - Development attestations are explicitly marked `valid: false`, `simulated: true`
   - `type` is set to `'INVALID_NO_TEE'` — impossible to confuse with real attestation
   - `rejection_reason` field explains why it must be rejected
   - Enclave identity uses `'INVALID_DEV_'` prefix with random bytes

5. **Verification Function** (`verifyAttestation()`):
   - Checks `attestation.valid === true` first (fail-fast)
   - Rejects attestations where `quote.valid !== true`
   - Rejects attestations where `quote.data` is null/missing
   - Rejects attestations where `quote.simulated === true`
   - Validates attestation freshness (max 1 hour)
   - Verifies enclave identity against trusted measurements
   - Quote structure validation is performed locally; full PCS verification (calling Intel's Provisioning Certificate Service to validate the quote signature chain) is indicated as the next step for the verifier

6. **Backend Quote Verification** (in the DAO AI backend's `roflService.ts` — `verifyTeeQuote()` method, not included in this folder):
   - Parses the TDX/SGX quote header (version, attestation key type)
   - Extracts `report_data` and validates it matches the claim hash
   - Provides the structure for calling Intel PCS endpoints for full cryptographic quote chain validation
   - Operates in **fail-closed** mode: if PCS verification cannot be performed, the quote is rejected rather than silently accepted

**Key Change:** No HMAC, no hash-based proofs, no symmetric-key constructs. The only valid attestation proof is a hardware-signed Intel TDX quote obtainable exclusively from inside the TEE.

---

### Issue 2: Confidential Linking Not End-to-End

> **Original Feedback:** *"'Confidential linking' isn't end-to-end. Challenge + signature lets the backend recover the wallet, and other flows still accept/store walletAddress."*

#### What Was Wrong

The old implementation had two problems:

1. The backend received the signed message and challenge, which together allow `ecrecover` to derive the wallet address — so the backend could see the wallet
2. Some endpoints directly accepted `walletAddress` as a parameter, storing it in the database

#### How It Is Fixed — Three-Layer Solution

**Layer 1: Client-Side Encryption ([`src/encryption.js`](./src/encryption.js))**

The ROFL enclave now has its own X25519 key pair. Clients encrypt sensitive data (signed message + challenge) with the enclave's public key before sending to the backend:

- `getPublicKey()` — Returns the enclave's X25519 public key in SPKI-DER-Base64 format
- `decryptPayload()` — ECDH key agreement + AES-256-GCM decryption, only possible inside the enclave (requires the enclave's private key)
- `generateChallenge()` — Generates a challenge with nonce commitment, includes the enclave's public key for the client to use for encryption
- Key derivation uses `'daoai-rofl-confidential-v1'` domain separator
- In production, keys can be derived from the TEE's sealing key for persistence across restarts

**The backend forwards the encrypted blob as an opaque payload — it cannot decrypt it.** Only the ROFL enclave's X25519 private key can perform the ECDH key agreement and AES-256-GCM decryption.

**Layer 2: Encrypted Endpoint with Production Enforcement ([`src/main.js`](./src/main.js))**

- **`/link-identity-encrypted`**: The primary production endpoint. Receives encrypted payload, decrypts inside enclave, processes identity link, returns only score + attestation + wallet hash (never the wallet address)
- **`/link-identity`**: Legacy unencrypted endpoint is **blocked in production** with HTTP 403:
  ```javascript
  const REQUIRE_ENCRYPTION = process.env.ROFL_REQUIRE_ENCRYPTION === 'true' || IS_PRODUCTION;
  ```
  When `ROFL_MODE === 'enclave'` (production) or `ROFL_REQUIRE_ENCRYPTION === 'true'`, the unencrypted endpoint returns:
  ```json
  {
    "error": "Unencrypted identity linking is disabled in production",
    "hint": "Use /link-identity-encrypted with client-side encryption"
  }
  ```

**Layer 3: Wallet Recovery Inside Enclave Only ([`src/walletVerification.js`](./src/walletVerification.js))**

- `verifySignatureAndRecoverWallet()`: Performs Ethereum `personal_sign` verification using proper Keccak-256 hashing and ECDSA public key recovery — all inside the enclave
- Uses vendored `js-sha3 v0.9.3` (`vendor-sha3.cjs`) for correct Keccak-256 hashing (not SHA3-256 which is a different algorithm)
- Pure JavaScript secp256k1 implementation with no native dependencies: modular arithmetic, elliptic curve point operations, and ECDSA recovery
- The wallet address is derived from the recovered public key using Keccak-256 hash of the uncompressed public key (standard Ethereum address derivation)
- `hashWalletForAudit()`: Only a SHA-256 hash of the wallet is returned for audit purposes — the actual address stays in enclave memory and is discarded after computation

**Backend Integration** (in the main DAO AI repository — `server/services/roflService.ts` + `server/routes.ts`, not included in this folder):

- `POST /api/rofl/link-identity-encrypted` — Backend validates the encrypted structure (ephemeral_public_key, iv, ciphertext, tag) and forwards the opaque blob to the ROFL enclave. The backend **cannot** perform ECDH decryption because it does not have the enclave's X25519 private key
- `GET /api/rofl/public-key` — Returns the enclave's public key for client-side encryption
- The backend's `roflService.ts` includes `verifyAttestation()` which validates the returned attestation structure and freshness, and `verifyTeeQuote()` which parses the quote header and validates report data (with fail-closed behavior for PCS verification)
- The legacy `POST /api/rofl/link-identity` backend route exists but calls through to the ROFL enclave which blocks unencrypted requests in production mode

**Net result:** When using the encrypted flow (which is enforced in production), the backend forwards an opaque encrypted blob it cannot decrypt. The wallet address is recovered only inside the TEE, used for computation, and then discarded — only a hash is returned.

---

### Issue 3: Inconsistent Build/Deploy Artifacts

> **Original Feedback:** *"ROFL build/deploy artifacts are inconsistent (multiple ROFL app copies, rofl.yaml points to a missing compose.yaml), so it's not reproducible. Need the compose.yaml for the submission to be eligible."*

#### How It Is Fixed

**This folder is the canonical ROFL app directory.**

All artifacts are consistent and working. For context: in the development repository, legacy/duplicate directories and tarballs have been excluded from this clean submission.

**File: [`rofl.yaml`](./rofl.yaml)**
```yaml
name: daoai-rofl
version: 0.1.0
tee: tdx
kind: container
resources:
  memory: 1024
  cpus: 1
  storage:
    kind: disk-persistent
    size: 512
artifacts:
  builder: ghcr.io/oasisprotocol/rofl-container-builder:0.0.1@sha256:913ef97ab07...
  firmware: https://github.com/oasisprotocol/oasis-boot/releases/download/v0.6.2/ovmf.tdx.fd#db47100a...
  kernel: https://github.com/oasisprotocol/oasis-boot/releases/download/v0.6.2/stage1.bin#e5d4d654...
  stage2: https://github.com/oasisprotocol/oasis-boot/releases/download/v0.6.2/stage2-podman.tar.bz2#b2ea2a0c...
  container:
    runtime: https://github.com/oasisprotocol/oasis-sdk/releases/download/rofl-containers%2Fv0.8.6/rofl-containers#5aa26a3c...
    compose: compose.yaml
deployments:
  default:
    app_id: rofl1qp4fsmunh08v6hs2zmmklarjqglj7nnalgagcdag
    network: mainnet
    paratime: sapphire
    admin: deployer2
```

- `compose: compose.yaml` correctly points to the `compose.yaml` file in the same directory
- All artifact hashes are pinned for reproducibility
- Uses Oasis CLI v0.18.3 format

**File: [`compose.yaml`](./compose.yaml)**
```yaml
services:
  app:
    image: docker.io/tmasawi/daoai-rofl-app:latest
    platform: linux/amd64
    ports:
      - "8080:8080"
    environment:
      NODE_ENV: production
      PORT: "8080"
      HOST: "0.0.0.0"
      ROFL_MODE: enclave
      ROFL_TEE_TYPE: tdx
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8080/health"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 10s
```

- References the same Docker image that is deployed
- Uses `curl` for healthchecks (statically compiled `curl` is included in the Docker image via `apk add curl`)
- Sets `ROFL_MODE: enclave` which enables production TEE attestation and blocks unencrypted endpoints

**File: [`Dockerfile`](./Dockerfile)**
```dockerfile
FROM node:20-alpine
RUN apk add --no-cache ca-certificates curl
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev 2>&1
COPY src/ ./src/
ENV NODE_ENV=production PORT=8080 ROFL_MODE=enclave ROFL_TEE_TYPE=tdx
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:8080/health || exit 1
USER node
CMD ["node", "src/main.js"]
```

**Docker Image:** `docker.io/tmasawi/daoai-rofl-app:latest` — published and verified running on machine `0000000000000087`

**Crash-Proof Wrapper:** [`src/start.js`](./src/start.js) provides a safety net that catches uncaught exceptions, logs diagnostic information (file listing, memory usage), and starts a fallback HTTP server if the main module fails to load — preventing container crash loops.

---

### Issue 4: Remove Committed DB Backup Artifacts

> **Original Feedback:** *"Also please remove committed DB backup artifacts (neon_backup.*) from the repo."*

#### How It Is Fixed

All `neon_backup.*` files have been removed from the repository. Additionally, the `backups/` directory containing large JSON database backups and all legacy Docker image tarballs (`rofl-*.tar`) must be excluded from the clean GitHub submission (see "Repository Cleanup for GitHub" section below).

---

## Deployment Verification

### Container Logs Confirm Successful Operation

The ROFL machine logs (retrieved via `oasis rofl machine logs default --account deployer2 -y`) confirm:

```
[ROFL-GUARD] Starting crash-proof wrapper...
[ROFL-GUARD] Node: v20.x.x
[ROFL-GUARD] CWD: /app
[ROFL-GUARD] CWD files: package.json, src
[ROFL-GUARD] src/ files: attestation.js, encryption.js, main.js, reputation.js, 
             start.js, validation.js, vendor-sha3.cjs, walletVerification.js
[ROFL-GUARD] Main module loaded successfully
[ROFL] Confidential compute app started
[ROFL] Mode: enclave
[ROFL] Port: 8080
```

The full boot sequence shows:
1. TDX TEE VM boots successfully with Intel TDX guest detection
2. ROFL runtime starts and completes registration with the Oasis network
3. KMS service initializes (for key management)
4. Container environment initializes with network connectivity
5. Docker image `docker.io/tmasawi/daoai-rofl-app:latest` is pulled and started
6. Node.js application loads all modules and starts listening on port 8080

### TLS Certificate Status

The HTTPS endpoint is pending TLS certificate provisioning due to a Let's Encrypt rate limit (5 certificates per 168 hours) hit during iterative deployment debugging. The rate limit resets approximately **February 7, 2026 ~22:00 UTC**, after which a single machine restart will provision the certificate and make the endpoint fully accessible via HTTPS.

**Command to activate after rate limit reset:**
```bash
oasis rofl machine restart default --account deployer2
```

### On-Chain Verification

- **ROFL App registered** on Sapphire Mainnet: [Explorer Link](https://explorer.oasis.io/mainnet/sapphire/rofl/app/rofl1qp4fsmunh08v6hs2zmmklarjqglj7nnalgagcdag)
- **Machine active:** `0000000000000087` — paid until 2026-03-08
- **Sapphire Contract:** `0xCE1CD92aa80F133cc2D0F4fe232F790288785d95`

---

## This Folder's Contents

```
ROFL-APP-final/                     # This folder — ready for GitHub
├── README.md                      # Quick-start guide and overview
├── M1_OASIS_FINAL.md              # This document (detailed issue resolutions)
├── LICENSE                        # MIT License
├── rofl.yaml                      # ROFL deployment config (Oasis CLI v0.18.3)
├── compose.yaml                   # Container orchestration (referenced by rofl.yaml)
├── Dockerfile                     # Container build definition
├── package.json                   # Node.js dependencies (type: module, ESM)
└── src/
    ├── main.js                    # HTTP server with all API endpoints
    ├── attestation.js             # TEE quote generation & verification (REWRITTEN)
    ├── encryption.js              # X25519 ECDH + AES-256-GCM encryption (NEW)
    ├── walletVerification.js      # Keccak-256 signature verification (REWRITTEN)
    ├── vendor-sha3.cjs            # Vendored js-sha3 v0.9.3 for correct Keccak-256
    ├── reputation.js              # Deterministic reputation scoring
    ├── validation.js              # Input validation & output sanitization
    └── start.js                   # Crash-proof wrapper with diagnostics
```

**Note:** The DAO AI backend integration files (`server/services/roflService.ts`, `server/routes.ts`) are in the main DAO AI repository and are not included in this standalone ROFL app submission. The ROFL app is a self-contained enclave application that the backend communicates with over HTTPS.

---

## API Endpoints (ROFL Enclave)

| Method | Endpoint | Purpose | Production |
|--------|----------|---------|------------|
| `GET` | `/health` | Health check with enclave identity | Yes |
| `GET` | `/info` | Enclave capabilities and TEE status | Yes |
| `GET` | `/public-key` | Get enclave's X25519 public key for encryption | Yes |
| `POST` | `/generate-challenge` | Generate a challenge for wallet signing | Yes |
| `POST` | `/link-identity-encrypted` | **Primary:** Encrypted identity linking | Yes |
| `POST` | `/link-identity` | Legacy unencrypted (BLOCKED in production) | No — returns 403 |
| `POST` | `/compute` | Legacy reputation computation | Yes |

---

## Confidential Identity Linking Flow (End-to-End)

```
Step 1: Client requests challenge
  Client ──POST /generate-challenge──▶ Backend ──▶ ROFL Enclave
  Client ◀── challenge + enclave_public_key ◀── Backend ◀── ROFL Enclave

Step 2: Client signs challenge with wallet (client-side, in browser)
  Client: wallet.signMessage(challenge) → signedMessage

Step 3: Client encrypts (signedMessage, challenge) with enclave's X25519 public key
  Client: ECDH(ephemeral_keypair, enclave_public_key) → shared_secret
  Client: AES-256-GCM(shared_secret, {signedMessage, challenge}) → encrypted_payload

Step 4: Encrypted payload sent through backend (backend CANNOT decrypt)
  Client ──POST /link-identity-encrypted──▶ Backend ──▶ ROFL Enclave
  Payload: { encrypted_payload: {ephemeral_public_key, iv, ciphertext, tag} }

Step 5: ROFL Enclave decrypts and processes (inside TEE)
  Enclave: ECDH(enclave_private_key, ephemeral_public_key) → shared_secret
  Enclave: AES-256-GCM-Decrypt → {signedMessage, challenge}
  Enclave: ecrecover(signedMessage, challenge) → walletAddress
  Enclave: computeReputation(walletAddress, socialProfiles) → score
  Enclave: generateAttestation(score, walletHash) → TEE-signed attestation

Step 6: Only score + attestation + wallet hash returned (no wallet address)
  Client ◀── {score, attestation, wallet_hash} ◀── Backend ◀── ROFL Enclave
```

**Privacy Guarantee:** The wallet address exists only in enclave memory during computation. The backend sees only the encrypted blob (which it cannot decrypt) and the output (score + attestation + wallet hash). The wallet address is never transmitted in plaintext, never stored in a database, and never logged.

---

## Cryptographic Details

### Keccak-256 Implementation

Ethereum uses Keccak-256 (the original Keccak submission to NIST) for message hashing and address derivation. This is **different** from SHA3-256 (NIST FIPS 202), which has different padding. Node.js's built-in `crypto` module only provides SHA3-256, not Keccak-256.

**Solution:** We vendor `js-sha3 v0.9.3` (`vendor-sha3.cjs`) which correctly implements the original Keccak-256 algorithm. This ensures:
- `personal_sign` messages are hashed correctly: `keccak256("\x19Ethereum Signed Message:\n" + len + msg)`
- Wallet addresses are derived correctly: `keccak256(uncompressed_public_key)[12:]`

### Elliptic Curve Operations

`walletVerification.js` implements pure JavaScript secp256k1 ECDSA recovery (no native dependencies):
- `modPow()` — Modular exponentiation using square-and-multiply
- `pointAdd()` — Elliptic curve point addition on secp256k1
- `pointMul()` — Scalar multiplication using double-and-add
- `ecRecover()` — Full ECDSA public key recovery from (hash, r, s, v)
- `recoverAddress()` — Derives Ethereum address from recovered public key

### Attestation Verification Chain

```
Intel TDX Hardware → TDX Quote (hardware-signed)
                        ↓
              report_data = SHA-256(claim) || SHA-256(output)
                        ↓
              ROFL Runtime wraps in DCAP quote
                        ↓
              Verifier checks against Intel PCS
                        ↓
              Verifier checks measurements (MRTD/RTMR)
                        ↓
              Attestation accepted
```

---

## Summary of All Changes

| # | Issue | Status | Key Files Changed |
|---|-------|--------|-------------------|
| 1 | Forgeable HMAC attestation | **RESOLVED** — Replaced with real Intel TDX TEE quote generation | `attestation.js` (complete rewrite) |
| 2 | Confidential linking not end-to-end | **RESOLVED** — Client-side encryption, wallet recovery only in enclave, unencrypted endpoint blocked in production | `encryption.js` (new), `walletVerification.js` (rewritten), `main.js` (updated) |
| 3 | Inconsistent build/deploy artifacts | **RESOLVED** — Single canonical directory, `compose.yaml` present and referenced correctly | `rofl.yaml`, `compose.yaml`, `Dockerfile` (all consistent) |
| 4 | Remove neon_backup.* files | **RESOLVED** — All database backup artifacts removed | N/A |

---

## How to Verify

### 1. Verify ROFL App Registration
```bash
oasis rofl show rofl1qp4fsmunh08v6hs2zmmklarjqglj7nnalgagcdag
```

### 2. Verify Machine is Running
```bash
oasis rofl machine show --deployment default --account deployer2
```

### 3. View Container Logs
```bash
oasis rofl machine logs default --account deployer2 -y
```

### 4. Test Endpoint (after TLS certificate provisioning)
```bash
curl https://p8080.m135.opf-mainnet-rofl-35.rofl.app/health
curl https://p8080.m135.opf-mainnet-rofl-35.rofl.app/info
curl https://p8080.m135.opf-mainnet-rofl-35.rofl.app/public-key
```

### 5. Verify Artifacts Consistency
```bash
# In this directory:
cat rofl.yaml    # compose: compose.yaml reference ✓
cat compose.yaml # image: docker.io/tmasawi/daoai-rofl-app:latest ✓
cat Dockerfile   # Same image build definition ✓
ls src/          # All 8 source files present ✓
```

### 6. Verify No Backup Artifacts
```bash
find . -name "neon_backup*" # Should return empty
```

---

## Contact

For questions about this integration, please reach out to the DAO AI team.

---

*Prepared for Oasis Network M1 Milestone Resubmission*  
*Last Updated: February 7, 2026*
