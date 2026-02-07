/**
 * ROFL Encryption Module for Confidential Identity Linking
 * 
 * This module provides encryption/decryption capabilities for the ROFL enclave.
 * The enclave has a key pair where:
 * - Public key is shared with clients for encrypting sensitive data
 * - Private key stays in the enclave for decryption
 * 
 * This ensures TRUE end-to-end confidentiality:
 * - Client encrypts (signedMessage, challenge) with enclave's public key
 * - Backend forwards encrypted blob - CANNOT decrypt
 * - Only ROFL enclave can decrypt and recover wallet
 * 
 * @module encryption
 */

import crypto from 'crypto';

const IS_PRODUCTION = process.env.ROFL_MODE === 'enclave';

let enclaveKeyPair = null;

/**
 * Initialize or get the enclave's key pair
 * 
 * In production, this could be derived from the TEE's sealing key
 * to ensure the same keys across restarts within the same enclave.
 * 
 * @returns {Object} The enclave's key pair
 */
function getEnclaveKeyPair() {
  if (enclaveKeyPair) {
    return enclaveKeyPair;
  }

  if (IS_PRODUCTION && globalThis.__ROFL_RUNTIME__?.getSealedKeyPair) {
    // In production, use TEE-sealed key pair
    enclaveKeyPair = globalThis.__ROFL_RUNTIME__.getSealedKeyPair();
  } else {
    // Generate an ephemeral key pair
    // In development, this changes on each restart
    // In production without sealing, this should be avoided
    enclaveKeyPair = crypto.generateKeyPairSync('x25519');
    
    if (IS_PRODUCTION) {
      console.warn('[ROFL Encryption] WARNING: Using ephemeral key pair in production. Keys will change on restart.');
    }
  }

  return enclaveKeyPair;
}

/**
 * Get the enclave's public key for client encryption
 * 
 * @returns {Object} Public key information for clients
 */
export function getPublicKey() {
  const keyPair = getEnclaveKeyPair();
  
  // Export public key in a format clients can use
  const publicKeyDer = keyPair.publicKey.export({ type: 'spki', format: 'der' });
  const publicKeyBase64 = publicKeyDer.toString('base64');

  return {
    public_key: publicKeyBase64,
    key_type: 'x25519',
    algorithm: 'ECDH-ES+A256GCM',
    format: 'spki-der-base64',
    enclave_mode: IS_PRODUCTION ? 'production' : 'development',
    warning: IS_PRODUCTION ? null : 'Development mode - key is ephemeral'
  };
}

/**
 * Decrypt data that was encrypted with the enclave's public key
 * 
 * Expected encrypted payload format:
 * {
 *   ephemeral_public_key: base64,  // Client's ephemeral public key
 *   iv: base64,                     // Initialization vector
 *   ciphertext: base64,            // Encrypted data
 *   tag: base64                    // Authentication tag
 * }
 * 
 * @param {Object} encryptedPayload - The encrypted payload from client
 * @returns {Object} The decrypted data
 */
export function decryptPayload(encryptedPayload) {
  try {
    const keyPair = getEnclaveKeyPair();

    // Parse the encrypted payload
    const { ephemeral_public_key, iv, ciphertext, tag } = encryptedPayload;

    if (!ephemeral_public_key || !iv || !ciphertext || !tag) {
      throw new Error('Invalid encrypted payload structure');
    }

    // Import client's ephemeral public key
    const clientPublicKeyDer = Buffer.from(ephemeral_public_key, 'base64');
    const clientPublicKey = crypto.createPublicKey({
      key: clientPublicKeyDer,
      type: 'spki',
      format: 'der'
    });

    // Derive shared secret using ECDH
    const sharedSecret = crypto.diffieHellman({
      publicKey: clientPublicKey,
      privateKey: keyPair.privateKey
    });

    // Derive encryption key from shared secret
    const encryptionKey = crypto.createHash('sha256')
      .update(sharedSecret)
      .update('daoai-rofl-confidential-v1')
      .digest();

    // Decrypt using AES-256-GCM
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      encryptionKey,
      Buffer.from(iv, 'base64')
    );
    decipher.setAuthTag(Buffer.from(tag, 'base64'));

    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(ciphertext, 'base64')),
      decipher.final()
    ]);

    return JSON.parse(decrypted.toString('utf8'));

  } catch (error) {
    console.error('[ROFL Encryption] Decryption failed:', error.message);
    throw new Error(`Decryption failed: ${error.message}`);
  }
}

/**
 * Generate a challenge for identity linking
 * 
 * The challenge includes:
 * - A nonce that only the enclave knows
 * - A timestamp for freshness
 * - The enclave's public key for encryption
 * 
 * @param {string} userId - The DAO AI user ID
 * @returns {Object} Challenge data for the client
 */
export function generateChallenge(userId) {
  const nonce = crypto.randomBytes(32).toString('hex');
  const timestamp = Date.now();
  
  // Create the challenge message
  const challengeMessage = `DAOAI Confidential Identity Verification\nUser: ${userId}\nTimestamp: ${timestamp}\nNonce: ${nonce}`;
  
  // Create a commitment to the nonce (so we can verify later)
  const nonceCommitment = crypto.createHash('sha256')
    .update(nonce)
    .digest('hex');

  return {
    challenge: challengeMessage,
    nonce_commitment: nonceCommitment,
    timestamp,
    expires_at: timestamp + (5 * 60 * 1000), // 5 minutes
    encryption_required: true,
    public_key: getPublicKey()
  };
}

/**
 * Verify that a decrypted challenge matches our generated one
 * 
 * @param {string} challenge - The challenge string
 * @param {string} nonceCommitment - The commitment we stored
 * @returns {boolean} Whether the challenge is valid
 */
export function verifyChallenge(challenge, nonceCommitment) {
  // Extract nonce from challenge
  const nonceMatch = challenge.match(/Nonce:\s*([a-f0-9]{64})/);
  if (!nonceMatch) {
    return false;
  }

  const nonce = nonceMatch[1];
  
  // Verify the commitment
  const expectedCommitment = crypto.createHash('sha256')
    .update(nonce)
    .digest('hex');

  return expectedCommitment === nonceCommitment;
}
