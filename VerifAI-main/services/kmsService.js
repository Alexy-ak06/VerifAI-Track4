require('dotenv').config();
const crypto = require('crypto');
const { KMSClient, SignCommand, VerifyCommand } = require('@aws-sdk/client-kms');

const REGION = process.env.AWS_REGION || 'us-east-1';
const kmsClient = new KMSClient({ region: REGION });

/**
 * Signs a 32-byte SHA-256 hex digest using AWS KMS ECDSA_SHA_256 asymmetric key.
 */
async function signDigestWithKms(sha256Hex) {
    const keyId = process.env.KMS_KEY_ID;
    if (!keyId) {
        throw new Error('KMS_KEY_ID is not configured in environment.');
    }

    const digestBuffer = Buffer.from(sha256Hex, 'hex');
    const result = await kmsClient.send(
        new SignCommand({
            KeyId: keyId,
            Message: digestBuffer,
            MessageType: 'DIGEST',
            SigningAlgorithm: 'ECDSA_SHA_256'
        })
    );

    return Buffer.from(result.Signature).toString('base64');
}

/**
 * Verifies a 32-byte SHA-256 hex digest against a base64 KMS ECDSA_SHA_256 signature.
 */
async function verifyDigestWithKms(sha256Hex, kmsSignatureBase64) {
    const keyId = process.env.KMS_KEY_ID;
    if (!keyId) {
        return { verified: false, status: 'INVALID', reason: 'KMS_KEY_ID is not configured.' };
    }
    if (!kmsSignatureBase64) {
        return { verified: false, status: 'INVALID', reason: 'No KMS signature stored on registry record.' };
    }

    try {
        const digestBuffer = Buffer.from(sha256Hex, 'hex');
        const signatureBuffer = Buffer.from(kmsSignatureBase64, 'base64');

        const result = await kmsClient.send(
            new VerifyCommand({
                KeyId: keyId,
                Message: digestBuffer,
                MessageType: 'DIGEST',
                Signature: signatureBuffer,
                SigningAlgorithm: 'ECDSA_SHA_256'
            })
        );

        const verified = Boolean(result.SignatureValid);
        return {
            verified,
            status: verified ? 'VERIFIED' : 'INVALID',
            reason: verified ? null : 'KMS signature verification returned false.'
        };
    } catch (err) {
        if (err && (err.name === 'KMSInvalidSignatureException' || err.name === 'InvalidCiphertextException')) {
            return {
                verified: false,
                status: 'INVALID',
                reason: 'KMS ECDSA_SHA_256 signature does not match digest.'
            };
        }
        return {
            verified: false,
            status: 'INVALID',
            reason: `KMS verification error: ${err.message}`
        };
    }
}

/**
 * Builds the canonical JSON string for certificate metadata fields in fixed key order.
 */
function buildCanonicalMetadataJson({ cert_id, recipient_name, issuer, event_or_course, issue_date }) {
    return JSON.stringify({
        cert_id: String(cert_id || '').trim(),
        recipient_name: String(recipient_name || '').trim(),
        issuer: String(issuer || '').trim(),
        event_or_course: String(event_or_course || '').trim(),
        issue_date: String(issue_date || '').trim()
    });
}

/**
 * Computes the SHA-256 hex digest of the canonical metadata JSON string.
 */
function computeMetadataSha256(metadataFields) {
    const canonicalJson = buildCanonicalMetadataJson(metadataFields);
    return crypto.createHash('sha256').update(canonicalJson, 'utf8').digest('hex');
}

/**
 * Signs canonical certificate metadata JSON using AWS KMS ECDSA_SHA_256.
 */
async function signMetadataWithKms(metadataFields) {
    const digestHex = computeMetadataSha256(metadataFields);
    return signDigestWithKms(digestHex);
}

/**
 * Verifies canonical certificate metadata JSON against a stored base64 KMS ECDSA_SHA_256 signature.
 */
async function verifyMetadataWithKms(metadataFields, metadataSignatureBase64) {
    if (!metadataSignatureBase64) {
        return {
            verified: false,
            status: 'NOT_SIGNED',
            reason: 'No metadata_signature stored on registry record.'
        };
    }
    const digestHex = computeMetadataSha256(metadataFields);
    return verifyDigestWithKms(digestHex, metadataSignatureBase64);
}

module.exports = {
    REGION,
    kmsClient,
    signDigestWithKms,
    verifyDigestWithKms,
    buildCanonicalMetadataJson,
    computeMetadataSha256,
    signMetadataWithKms,
    verifyMetadataWithKms
};
