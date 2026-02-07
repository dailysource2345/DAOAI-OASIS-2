/**
 * Wallet Signature Verification Module
 * 
 * This module verifies wallet ownership through signed messages,
 * allowing the enclave to recover the wallet address from a signature
 * without the backend ever seeing the actual wallet address.
 * 
 * SECURITY GUARANTEES:
 * - Wallet address is derived inside the enclave from the signature
 * - Backend never receives or processes the wallet address
 * - Only the enclave can link wallet ↔ identity
 * 
 * @module walletVerification
 */

import crypto from 'crypto';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const sha3Source = readFileSync(join(__dirname, 'vendor-sha3.cjs'), 'utf8');
const sha3Module = { exports: {} };
(new Function('module', 'exports', sha3Source))(sha3Module, sha3Module.exports);
const sha3 = sha3Module.exports;

function keccak256(data) {
  if (Buffer.isBuffer(data) || data instanceof Uint8Array) {
    return Buffer.from(sha3.keccak256(Array.from(data)), 'hex');
  }
  return Buffer.from(sha3.keccak256(data), 'hex');
}

function isValidEthAddress(address) {
  return /^0x[0-9a-fA-F]{40}$/.test(address);
}

function recoverAddress(msgHash, r, s, v) {
  try {
    const EC = crypto.createECDH('secp256k1');
    
    const signature = Buffer.concat([r, s]);
    const recoveryParam = v;
    
    const pubKeyBuffer = ecRecover(msgHash, signature, recoveryParam);
    if (!pubKeyBuffer) return null;
    
    const pubKeyHash = keccak256(pubKeyBuffer.subarray(1));
    return '0x' + pubKeyHash.subarray(12).toString('hex');
  } catch (error) {
    console.error('[ROFL] Address recovery error:', error.message);
    return null;
  }
}

function ecRecover(msgHash, signature, recoveryId) {
  try {
    const r = signature.subarray(0, 32);
    const s = signature.subarray(32, 64);
    
    const rBigInt = BigInt('0x' + r.toString('hex'));
    const sBigInt = BigInt('0x' + s.toString('hex'));
    
    const n = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
    const p = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F');
    const a = BigInt(0);
    const b = BigInt(7);
    const Gx = BigInt('0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798');
    const Gy = BigInt('0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8');
    
    const isOdd = recoveryId & 1;
    const x = rBigInt + BigInt(recoveryId >> 1) * n;
    
    if (x >= p) return null;
    
    const ySquared = (modPow(x, 3n, p) + a * x + b) % p;
    let y = modPow(ySquared, (p + 1n) / 4n, p);
    
    if ((y % 2n === 1n) !== (isOdd === 1)) {
      y = p - y;
    }
    
    const Rx = x;
    const Ry = y;
    
    const e = BigInt('0x' + msgHash.toString('hex'));
    const rInv = modPow(rBigInt, n - 2n, n);
    
    const u1 = (n - e % n) * rInv % n;
    const u2 = sBigInt * rInv % n;
    
    const point = pointAdd(
      pointMul(Gx, Gy, u1, p, a, n),
      pointMul(Rx, Ry, u2, p, a, n),
      p
    );
    
    if (!point) return null;
    
    const pubKey = Buffer.alloc(65);
    pubKey[0] = 0x04;
    const xBuf = bigIntToBuffer(point[0], 32);
    const yBuf = bigIntToBuffer(point[1], 32);
    xBuf.copy(pubKey, 1);
    yBuf.copy(pubKey, 33);
    
    return pubKey;
  } catch (error) {
    console.error('[ROFL] EC recovery error:', error.message);
    return null;
  }
}

function modPow(base, exp, mod) {
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp % 2n === 1n) result = result * base % mod;
    exp = exp / 2n;
    base = base * base % mod;
  }
  return result;
}

function pointAdd(p1, p2, mod) {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2 && y1 === y2) {
    const s = (3n * x1 * x1) * modPow(2n * y1, mod - 2n, mod) % mod;
    const x3 = (s * s - 2n * x1) % mod;
    const y3 = (s * (x1 - x3) - y1) % mod;
    return [(x3 + mod) % mod, (y3 + mod) % mod];
  }
  const s = (y2 - y1 + mod) * modPow((x2 - x1 + mod) % mod, mod - 2n, mod) % mod;
  const x3 = (s * s - x1 - x2 + 3n * mod) % mod;
  const y3 = (s * (x1 - x3 + mod) - y1 + mod) % mod;
  return [(x3 + mod) % mod, (y3 + mod) % mod];
}

function pointMul(px, py, k, mod, a, n) {
  if (k === 0n) return null;
  let result = null;
  let current = [px, py];
  let scalar = k;
  while (scalar > 0n) {
    if (scalar % 2n === 1n) {
      result = pointAdd(result, current, mod);
    }
    current = pointAdd(current, current, mod);
    scalar = scalar / 2n;
  }
  return result;
}

function bigIntToBuffer(value, length) {
  const hex = value.toString(16).padStart(length * 2, '0');
  return Buffer.from(hex, 'hex');
}

/**
 * Verify a signed message and recover the wallet address
 * 
 * This is the core privacy-preserving operation:
 * - Client signs a message with their wallet (client-side)
 * - Backend forwards the signature to ROFL (never sees wallet)
 * - ROFL recovers the wallet address from the signature
 * 
 * @param {string} signedMessage - The signature from the wallet
 * @param {string} challenge - The original challenge message that was signed
 * @returns {Object} Verification result with recovered wallet address
 */
export async function verifySignatureAndRecoverWallet(signedMessage, challenge) {
  try {
    const messagePrefix = '\x19Ethereum Signed Message:\n';
    const messageBytes = Buffer.from(challenge, 'utf8');
    const prefixedMessage = Buffer.concat([
      Buffer.from(messagePrefix + messageBytes.length, 'utf8'),
      messageBytes
    ]);

    const keccakHash = keccak256(prefixedMessage);

    const sigBytes = Buffer.from(signedMessage.replace('0x', ''), 'hex');
    if (sigBytes.length !== 65) {
      return { valid: false, error: 'Invalid signature length' };
    }

    const r = sigBytes.subarray(0, 32);
    const s = sigBytes.subarray(32, 64);
    let v = sigBytes[64];
    if (v >= 27) v -= 27;

    const recoveredAddress = recoverAddress(keccakHash, r, s, v);
    
    if (!recoveredAddress || !isValidEthAddress(recoveredAddress)) {
      return {
        valid: false,
        error: 'Failed to recover valid wallet address from signature'
      };
    }

    // Validate the challenge format
    if (!isValidChallenge(challenge)) {
      return {
        valid: false,
        error: 'Invalid challenge format'
      };
    }

    // Extract timestamp from challenge and validate it's recent
    const timestampMatch = challenge.match(/Timestamp:\s*(\d+)/);
    if (timestampMatch) {
      const timestamp = parseInt(timestampMatch[1], 10);
      const now = Date.now();
      const maxAge = 5 * 60 * 1000; // 5 minutes
      
      if (now - timestamp > maxAge) {
        return {
          valid: false,
          error: 'Challenge has expired'
        };
      }
    }

    return {
      valid: true,
      walletAddress: recoveredAddress.toLowerCase(),
      checksumAddress: recoveredAddress
    };

  } catch (error) {
    console.error('[ROFL] Signature verification error:', error.message);
    return {
      valid: false,
      error: 'Invalid signature'
    };
  }
}

/**
 * Validate challenge message format
 */
function isValidChallenge(challenge) {
  if (typeof challenge !== 'string') return false;
  if (challenge.length < 20 || challenge.length > 500) return false;
  
  // Must contain expected prefix
  if (!challenge.includes('DAOAI')) return false;
  
  // Must contain a timestamp
  if (!challenge.includes('Timestamp:')) return false;
  
  return true;
}

/**
 * Validate signed message input format
 */
export function validateSignedInput(input) {
  if (!input || typeof input !== 'object') {
    return {
      valid: false,
      error: 'Input must be a valid object'
    };
  }

  // Validate signed_message
  if (!input.signed_message || typeof input.signed_message !== 'string') {
    return {
      valid: false,
      error: 'signed_message is required and must be a string'
    };
  }

  // Validate signature format (should be 65 bytes = 132 hex chars with 0x prefix)
  if (!input.signed_message.startsWith('0x') || input.signed_message.length !== 132) {
    return {
      valid: false,
      error: 'Invalid signature format'
    };
  }

  // Validate challenge
  if (!input.challenge || typeof input.challenge !== 'string') {
    return {
      valid: false,
      error: 'challenge is required and must be a string'
    };
  }

  // Validate daoai_user_id
  if (!input.daoai_user_id || typeof input.daoai_user_id !== 'string') {
    return {
      valid: false,
      error: 'daoai_user_id is required and must be a string'
    };
  }

  // Validate social_profiles
  if (!input.social_profiles || typeof input.social_profiles !== 'object') {
    return {
      valid: false,
      error: 'social_profiles is required and must be an object'
    };
  }

  const profileKeys = Object.keys(input.social_profiles);
  if (profileKeys.length === 0) {
    return {
      valid: false,
      error: 'At least one social profile is required'
    };
  }

  // Validate platforms
  const validPlatforms = ['twitter', 'github', 'discord', 'telegram', 'linkedin'];
  for (const platform of profileKeys) {
    if (!validPlatforms.includes(platform)) {
      return {
        valid: false,
        error: `Unknown platform: ${platform}`
      };
    }
  }

  return { valid: true };
}

/**
 * Create a hash of the wallet address for logging/auditing
 * without revealing the actual address
 */
export async function hashWalletForAudit(walletAddress) {
  return crypto.createHash('sha256')
    .update(walletAddress.toLowerCase())
    .digest('hex');
}
