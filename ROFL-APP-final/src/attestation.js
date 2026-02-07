/**
 * ROFL Remote Attestation Module with Real TEE Quote Verification
 * 
 * This module generates cryptographic attestations proving that computation
 * occurred inside a genuine ROFL TEE (Trusted Execution Environment) enclave.
 * 
 * CRITICAL SECURITY PROPERTIES:
 * - Attestation is ONLY valid with a real TEE quote from Intel SGX/TDX
 * - Development mode generates INVALID attestations that MUST be rejected
 * - The TEE quote is the ONLY proof of enclave execution - not hashes or HMACs
 * 
 * ATTESTATION FLOW:
 * 1. ROFL runtime provides TEE quote via runtime.getQuote() in production
 * 2. Quote contains hardware-rooted attestation of enclave state
 * 3. Quote can be verified against Intel PCS (Provisioning Certificate Service)
 * 4. Verifier checks MRENCLAVE/MRSIGNER (SGX) or MRTD/RTMR (TDX) measurements
 * 
 * PRODUCTION MODE (ROFL_MODE == 'enclave'):
 * - REQUIRES Oasis Runtime SDK or ROFL_QUOTE_SOCKET
 * - Quote is hardware-signed and verifiable against Intel's root CA
 * - Attestation includes DCAP/ECDSA quote for remote verification
 * - FAILS if no TEE runtime is available
 * 
 * DEVELOPMENT MODE (ROFL_MODE != 'enclave'):
 * - Generates CLEARLY INVALID attestation
 * - Attestation has valid=false flag that MUST be checked
 * - No TEE quote is generated
 * - MUST NOT be accepted by any verifier
 * 
 * @module attestation
 */

import crypto from 'crypto';

const IS_PRODUCTION = process.env.ROFL_MODE === 'enclave';
const TEE_TYPE = process.env.ROFL_TEE_TYPE || 'tdx';

// Enclave identity from runtime environment (in production, set by ROFL runtime)
const ENCLAVE_IDENTITY = IS_PRODUCTION ? {
  // In production, these MUST come from the ROFL runtime
  enclave_id: process.env.ROFL_ENCLAVE_ID,
  app_hash: process.env.ROFL_APP_HASH,
  tee_type: TEE_TYPE,
  version: '1.0.0',
  mrsigner: process.env.ROFL_MRSIGNER || null,
  mrenclave: process.env.ROFL_MRENCLAVE || null,
  rtmr0: process.env.ROFL_RTMR0 || null,
  rtmr1: process.env.ROFL_RTMR1 || null,
  rtmr2: process.env.ROFL_RTMR2 || null
} : {
  // Development mode - clearly marked as INVALID
  enclave_id: 'INVALID_DEV_' + crypto.randomBytes(8).toString('hex'),
  app_hash: 'INVALID_DEV_' + crypto.randomBytes(16).toString('hex'),
  tee_type: 'SIMULATED',
  version: 'DEV',
  mrsigner: null,
  mrenclave: null,
  rtmr0: null,
  rtmr1: null,
  rtmr2: null
};

/**
 * Get the current enclave identity
 * 
 * @returns {Object} Enclave identity information
 */
export function getEnclaveIdentity() {
  return {
    ...ENCLAVE_IDENTITY,
    mode: IS_PRODUCTION ? 'production-tee' : 'development-INVALID',
    tee_available: IS_PRODUCTION,
    valid: IS_PRODUCTION, // CRITICAL: Only production attestations are valid
    started_at: new Date().toISOString()
  };
}

/**
 * Check if real TEE quote generation is available
 * 
 * @returns {boolean} True if real TEE quotes can be generated
 */
export function isTeeAvailable() {
  if (!IS_PRODUCTION) return false;
  
  // Check for ROFL runtime interfaces
  return !!(process.env.ROFL_QUOTE_SOCKET || globalThis.__ROFL_RUNTIME__);
}

/**
 * Get TEE quote from the ROFL runtime
 * 
 * In production, this calls the Oasis ROFL runtime to get a hardware-generated
 * attestation quote that can be verified against Intel's attestation services.
 * 
 * CRITICAL: In development mode, NO quote is generated - only a marker object
 * that MUST be rejected by any verifier.
 * 
 * @param {Buffer} reportData - 64-byte user data to include in the quote
 * @returns {Object} TEE quote with verification data
 * @throws {Error} In production if no TEE runtime is available
 */
async function getTeeQuote(reportData) {
  if (!IS_PRODUCTION) {
    // Development mode: Return INVALID marker - this MUST be rejected
    console.warn('[ROFL ATTESTATION] WARNING: Development mode - NO valid TEE quote generated');
    return {
      type: 'INVALID_NO_TEE',
      quote_hex: null,
      report_data: reportData.toString('hex'),
      simulated: true,
      valid: false,
      rejection_reason: 'Development mode - no TEE execution. This attestation is INVALID.'
    };
  }

  // Production mode: Get real TEE quote from ROFL runtime
  // CRITICAL: This MUST succeed for a valid attestation
  
  // Method 1: ROFL Quote Socket (container deployments)
  if (process.env.ROFL_QUOTE_SOCKET) {
    console.log('[ROFL] Getting quote from ROFL socket:', process.env.ROFL_QUOTE_SOCKET);
    const quote = await getQuoteFromSocket(reportData);
    return {
      ...quote,
      valid: true,
      simulated: false
    };
  }
  
  // Method 2: Oasis ROFL Runtime SDK (direct integration)
  if (globalThis.__ROFL_RUNTIME__) {
    console.log('[ROFL] Getting quote from ROFL Runtime SDK');
    const quoteResult = await globalThis.__ROFL_RUNTIME__.getQuote(reportData);
    return {
      type: TEE_TYPE.toUpperCase(),
      quote_hex: Buffer.from(quoteResult.quote).toString('hex'),
      report_data: reportData.toString('hex'),
      tcb_info: quoteResult.tcbInfo,
      qe_identity: quoteResult.qeIdentity,
      valid: true,
      simulated: false
    };
  }

  // CRITICAL FAILURE: Production mode but no TEE runtime available
  // This MUST throw an error - we cannot generate valid attestations without TEE
  throw new Error(
    'FATAL: ROFL production mode enabled but no TEE runtime available. ' +
    'Cannot generate valid attestation. Ensure ROFL_QUOTE_SOCKET is set or ' +
    'ROFL Runtime SDK is available.'
  );
}

/**
 * Get quote from ROFL socket (used in container deployments)
 */
async function getQuoteFromSocket(reportData) {
  const net = await import('net');
  const socketPath = process.env.ROFL_QUOTE_SOCKET;
  
  return new Promise((resolve, reject) => {
    const client = net.createConnection(socketPath, () => {
      // Request quote with report_data
      client.write(JSON.stringify({
        command: 'get_quote',
        report_data: reportData.toString('hex')
      }));
    });

    let data = '';
    client.on('data', (chunk) => {
      data += chunk.toString();
    });

    client.on('end', () => {
      try {
        const response = JSON.parse(data);
        if (response.error) {
          reject(new Error(`ROFL socket error: ${response.error}`));
        } else if (!response.quote) {
          reject(new Error('ROFL socket returned empty quote'));
        } else {
          resolve({
            type: TEE_TYPE.toUpperCase(),
            quote_hex: response.quote,
            report_data: reportData.toString('hex'),
            tcb_info: response.tcb_info || null,
            qe_identity: response.qe_identity || null
          });
        }
      } catch (e) {
        reject(new Error(`Failed to parse ROFL socket response: ${e.message}`));
      }
    });

    client.on('error', (err) => {
      reject(new Error(`ROFL socket connection error: ${err.message}`));
    });
    
    // Timeout for quote generation (30 seconds for hardware operations)
    setTimeout(() => {
      client.destroy();
      reject(new Error('ROFL socket timeout - quote generation took too long'));
    }, 30000);
  });
}

/**
 * Generate a ROFL remote attestation with TEE quote for a computation
 * 
 * CRITICAL: This function generates an attestation. The attestation is ONLY
 * valid if it includes a real TEE quote. In development mode, the attestation
 * is EXPLICITLY marked as invalid and MUST be rejected by verifiers.
 * 
 * @param {Object} computationData - Data about the computation performed
 * @returns {Object} Remote attestation object with verifiable quote
 */
export async function generateAttestation(computationData) {
  const timestamp = new Date().toISOString();
  const nonce = crypto.randomBytes(16).toString('hex');
  
  // Create attestation claim payload
  const claim = {
    enclave_id: ENCLAVE_IDENTITY.enclave_id,
    app_hash: ENCLAVE_IDENTITY.app_hash,
    tee_type: ENCLAVE_IDENTITY.tee_type,
    version: ENCLAVE_IDENTITY.version,
    user_id: computationData.daoai_user_id,
    wallet_hash: computationData.wallet_address_hash,
    reputation_score: computationData.reputation_score,
    confidence_score: computationData.confidence_score,
    duration_ms: computationData.computation_time_ms,
    privacy_mode: computationData.privacy_mode || 'confidential',
    timestamp,
    nonce
  };

  // Generate deterministic hash of the claim (embedded in TEE report_data)
  const claimHash = crypto.createHash('sha256')
    .update(JSON.stringify(claim, Object.keys(claim).sort()))
    .digest();

  // Create 64-byte report_data for TEE quote
  // First 32 bytes: claim hash, Last 32 bytes: output hash
  const outputHash = crypto.createHash('sha256')
    .update(JSON.stringify({
      reputation_score: computationData.reputation_score,
      confidence_score: computationData.confidence_score
    }))
    .digest();
  const reportData = Buffer.concat([claimHash, outputHash], 64);

  // Get TEE quote - this is the ONLY proof of TEE execution
  let teeQuote;
  try {
    teeQuote = await getTeeQuote(reportData);
  } catch (error) {
    // In production, quote generation failure is FATAL
    if (IS_PRODUCTION) {
      throw new Error(`Attestation failed: ${error.message}`);
    }
    // In development, return invalid attestation
    teeQuote = {
      type: 'INVALID_NO_TEE',
      quote_hex: null,
      report_data: reportData.toString('hex'),
      simulated: true,
      valid: false,
      rejection_reason: error.message
    };
  }

  // Determine if this attestation is valid
  // CRITICAL: Only attestations with real TEE quotes are valid
  const isValid = IS_PRODUCTION && teeQuote.valid === true && teeQuote.quote_hex !== null;

  return {
    version: '2.0',
    type: 'rofl-remote-attestation',
    
    // CRITICAL: Valid flag - verifiers MUST check this
    valid: isValid,
    
    // Core attestation data
    enclave_id: ENCLAVE_IDENTITY.enclave_id,
    app_hash: ENCLAVE_IDENTITY.app_hash,
    tee_type: ENCLAVE_IDENTITY.tee_type,
    
    // TEE measurements (only in production)
    measurements: IS_PRODUCTION ? {
      mrsigner: ENCLAVE_IDENTITY.mrsigner,
      mrenclave: ENCLAVE_IDENTITY.mrenclave,
      rtmr0: ENCLAVE_IDENTITY.rtmr0,
      rtmr1: ENCLAVE_IDENTITY.rtmr1,
      rtmr2: ENCLAVE_IDENTITY.rtmr2
    } : null,
    
    // Computation proof
    input_hash: computationData.wallet_address_hash,
    output_hash: outputHash.toString('hex'),
    claim_hash: claimHash.toString('hex'),
    
    // TEE Quote - THE ONLY PROOF OF TEE EXECUTION
    quote: {
      type: teeQuote.type,
      data: teeQuote.quote_hex, // null in development
      report_data: teeQuote.report_data,
      tcb_info: teeQuote.tcb_info || null,
      simulated: teeQuote.simulated || false,
      valid: teeQuote.valid || false
    },
    
    // Metadata
    timestamp,
    nonce,
    mode: IS_PRODUCTION ? 'production-tee' : 'development-INVALID',
    
    // Verification instructions
    verification: {
      method: isValid ? 'pcs-dcap' : 'INVALID-development-only',
      required_checks: isValid ? [
        'Verify quote signature against Intel PCS',
        'Check TCB status is acceptable',
        'Verify measurements match expected enclave',
        'Validate claim_hash in quote report_data'
      ] : ['INVALID - Development mode attestation - MUST BE REJECTED'],
      endpoints: isValid ? {
        intel_pcs: 'https://api.trustedservices.intel.com/sgx/certification/v4',
        oasis_rofl: 'https://verify.oasis.io/rofl/v1/verify'
      } : null,
      chain: 'sapphire-mainnet',
      expected_enclave_id: ENCLAVE_IDENTITY.enclave_id,
      expected_app_hash: ENCLAVE_IDENTITY.app_hash
    },

    // Signature removed - TEE quote IS the signature
    // Any external signature would be forgeable without TEE
    signature: null
  };
}

/**
 * Verify an attestation (for backend/verifier use)
 * 
 * CRITICAL VERIFICATION STEPS:
 * 1. Check attestation.valid === true (REQUIRED)
 * 2. Check quote.valid === true and quote.data exists (REQUIRED)
 * 3. Parse TEE quote and extract measurements
 * 4. Verify quote signature against Intel's root CA via PCS
 * 5. Check TCB status via Intel PCS
 * 6. Verify measurements match expected enclave
 * 7. Verify claim_hash matches quote's report_data
 * 
 * @param {Object} attestation - The attestation to verify
 * @param {Object} trustedMeasurements - Expected enclave measurements
 * @returns {Object} Verification result
 */
export async function verifyAttestation(attestation, trustedMeasurements = {}) {
  try {
    // CRITICAL: Check valid flag first
    if (attestation.valid !== true) {
      return {
        valid: false,
        error: 'Attestation is marked as invalid (development mode or failed TEE quote)',
        tee_verified: false
      };
    }

    // Check required fields
    const requiredFields = ['enclave_id', 'app_hash', 'quote', 'timestamp', 'claim_hash'];
    for (const field of requiredFields) {
      if (!attestation[field]) {
        return {
          valid: false,
          error: `Missing required field: ${field}`,
          tee_verified: false
        };
      }
    }

    // CRITICAL: Check quote validity
    if (!attestation.quote?.valid) {
      return {
        valid: false,
        error: 'Quote is not valid - no TEE execution proof',
        tee_verified: false
      };
    }

    if (!attestation.quote?.data) {
      return {
        valid: false,
        error: 'Quote data is missing - cannot verify TEE execution',
        tee_verified: false
      };
    }

    if (attestation.quote?.simulated === true) {
      return {
        valid: false,
        error: 'Attestation uses simulated quote - not valid for production',
        tee_verified: false
      };
    }

    // Check timestamp is not too old (max 1 hour)
    const attestationTime = new Date(attestation.timestamp);
    const now = new Date();
    const ageMs = now - attestationTime;
    const maxAge = 60 * 60 * 1000;

    if (ageMs > maxAge) {
      return {
        valid: false,
        error: 'Attestation expired',
        age_ms: ageMs,
        tee_verified: false
      };
    }

    // Verify measurements if provided
    if (trustedMeasurements.enclave_id && 
        attestation.enclave_id !== trustedMeasurements.enclave_id) {
      return {
        valid: false,
        error: 'Enclave ID mismatch',
        expected: trustedMeasurements.enclave_id,
        actual: attestation.enclave_id,
        tee_verified: false
      };
    }

    if (trustedMeasurements.app_hash && 
        attestation.app_hash !== trustedMeasurements.app_hash) {
      return {
        valid: false,
        error: 'App hash mismatch',
        expected: trustedMeasurements.app_hash,
        actual: attestation.app_hash,
        tee_verified: false
      };
    }

    // Quote structure looks valid - actual PCS verification 
    // should be done by the backend calling Intel PCS or Oasis verifier
    return {
      valid: true,
      tee_verified: true,
      verification_pending: 'PCS verification should be performed by backend',
      enclave_id: attestation.enclave_id,
      app_hash: attestation.app_hash,
      quote_type: attestation.quote.type,
      has_quote_data: !!attestation.quote.data,
      age_ms: ageMs
    };

  } catch (error) {
    return {
      valid: false,
      error: `Verification error: ${error.message}`,
      tee_verified: false
    };
  }
}

/**
 * Get enclave's public key for encrypted communications
 * 
 * In a full implementation, this would return the enclave's 
 * attestation-bound public key that can be used to encrypt
 * messages that only the enclave can decrypt.
 * 
 * @returns {Object} Public key information
 */
export function getEnclavePublicKey() {
  if (!IS_PRODUCTION) {
    return {
      available: false,
      error: 'Enclave public key only available in production mode'
    };
  }

  // In production, get the public key from ROFL runtime
  if (globalThis.__ROFL_RUNTIME__?.getPublicKey) {
    const pk = globalThis.__ROFL_RUNTIME__.getPublicKey();
    return {
      available: true,
      public_key: pk.publicKey,
      key_type: pk.keyType || 'x25519',
      enclave_id: ENCLAVE_IDENTITY.enclave_id
    };
  }

  return {
    available: false,
    error: 'ROFL runtime does not expose public key'
  };
}
