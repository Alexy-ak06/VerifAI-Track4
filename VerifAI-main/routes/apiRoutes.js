const express = require('express');
const router = express.Router();
const db = require('../db');
const { evaluateCertificate, MODEL_ID } = require('../services/groqService');
const { requireCognitoIssuer } = require('../middleware/cognitoAuth');
const {
    generateCertId,
    generateCertificatePng,
    computeSha256,
    normalizeUploadedDocument,
    prepareImageForVision
} = require('../services/certificateService');
const { decodeQrFromImage } = require('../services/qrService');
const {
    signDigestWithKms,
    verifyDigestWithKms,
    signMetadataWithKms,
    verifyMetadataWithKms
} = require('../services/kmsService');
const {
    uploadCertificateToS3,
    getCertificatePresignedUrl,
    sendCertificateEmail,
    startStepFunctionsBulk,
    loginWithCognito,
    respondNewPasswordChallenge,
    signUpWithCognito,
    confirmSignUpWithCognito
} = require('../services/awsTrustService');

const telemetryRing = [
    {
        timestamp: new Date().toISOString(),
        type: 'SYSTEM_INIT',
        message: `VerifAI AWS Serverless gateway online. Model=${MODEL_ID}, Storage=S3+DynamoDB, Signing=KMS(ECDSA_SHA_256).`
    }
];

function pushTelemetry(type, message) {
    telemetryRing.push({ timestamp: new Date().toISOString(), type, message });
    if (telemetryRing.length > 200) {
        telemetryRing.shift();
    }
}

function decodeJwtPayload(token) {
    try {
        const parts = String(token || '').split('.');
        if (parts.length !== 3) return {};
        return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    } catch {
        return {};
    }
}

function normalizeComparableText(value) {
    return String(value ?? '')
        .trim()
        .replace(/\s+/g, ' ')
        .toLowerCase();
}

const MONTH_MAP = {
    jan: 1, january: 1,
    feb: 2, february: 2,
    mar: 3, march: 3,
    apr: 4, april: 4,
    may: 5,
    jun: 6, june: 6,
    jul: 7, july: 7,
    aug: 8, august: 8,
    sep: 9, sept: 9, september: 9,
    oct: 10, october: 10,
    nov: 11, november: 11,
    dec: 12, december: 12
};

function parseCanonicalDateKey(value) {
    const raw = normalizeComparableText(value).replace(/,/g, '');
    if (!raw) return null;

    const isoMatch = raw.match(/^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$/);
    if (isoMatch) {
        return `${isoMatch[1]}-${isoMatch[2].padStart(2, '0')}-${isoMatch[3].padStart(2, '0')}`;
    }

    const mdyText = raw.match(/^([a-z]+)\s+(\d{1,2})\s+(\d{4})$/);
    if (mdyText && MONTH_MAP[mdyText[1]]) {
        return `${mdyText[3]}-${String(MONTH_MAP[mdyText[1]]).padStart(2, '0')}-${mdyText[2].padStart(2, '0')}`;
    }

    const dmyText = raw.match(/^(\d{1,2})\s+([a-z]+)\s+(\d{4})$/);
    if (dmyText && MONTH_MAP[dmyText[2]]) {
        return `${dmyText[3]}-${String(MONTH_MAP[dmyText[2]]).padStart(2, '0')}-${dmyText[1].padStart(2, '0')}`;
    }

    return null;
}

function compareSignedFields(registryCert, extracted) {
    const fields = [
        { key: 'recipient_name', label: 'Recipient Name', isDate: false },
        { key: 'issuer', label: 'Issuer', isDate: false },
        { key: 'event_or_course', label: 'Event / Course', isDate: false },
        { key: 'issue_date', label: 'Issue Date', isDate: true }
    ];

    const comparisons = fields.map(({ key, label, isDate }) => {
        const expected = registryCert ? registryCert[key] : null;
        const actual = extracted ? extracted[key] : null;
        const normExpected = normalizeComparableText(expected);
        const normActual = normalizeComparableText(actual);

        let matched = Boolean(normExpected) && normExpected === normActual;
        if (!matched && isDate && normExpected && normActual) {
            const d1 = parseCanonicalDateKey(normExpected);
            const d2 = parseCanonicalDateKey(normActual);
            if (d1 && d2) {
                matched = d1 === d2;
            }
        }

        return {
            field: key,
            label,
            expected: expected || null,
            extracted: actual || null,
            matched
        };
    });

    const mismatches = comparisons.filter((c) => !c.matched);
    return {
        allMatched: mismatches.length === 0,
        mismatches,
        comparisons
    };
}

/**
 * Shared issuance pipeline: Mint PNG+QR -> Dual KMS Sign (Artifact + Canonical Metadata) -> S3 Upload -> DynamoDB Put -> Audit Log.
 */
async function mintAndPersistCertificate({
    recipient_name,
    email = null,
    issuer,
    event_or_course,
    issue_date,
    category = 'OFFICIAL CREDENTIAL',
    template_theme = 'university_gold',
    actor = 'ISSUER_ADMIN'
}) {
    const cert_id = generateCertId();
    const cleanRecipient = recipient_name.trim();
    const cleanIssuer = issuer.trim();
    const cleanEvent = event_or_course.trim();
    const cleanDate = issue_date.trim();
    const cleanCategory = String(category || 'OFFICIAL CREDENTIAL').trim();

    const { pngBuffer, sha256Hash, templateTheme, verificationUrl } = await generateCertificatePng({
        cert_id,
        recipient_name: cleanRecipient,
        issuer: cleanIssuer,
        event_or_course: cleanEvent,
        issue_date: cleanDate,
        category: cleanCategory,
        template_theme
    });

    const [kms_signature, metadata_signature] = await Promise.all([
        signDigestWithKms(sha256Hash),
        signMetadataWithKms({
            cert_id,
            recipient_name: cleanRecipient,
            issuer: cleanIssuer,
            event_or_course: cleanEvent,
            issue_date: cleanDate
        })
    ]);

    const { s3Key } = await uploadCertificateToS3(cert_id, pngBuffer);
    const presignedUrl = await getCertificatePresignedUrl(s3Key, 900);

    const certificate = await db.putCertificate({
        cert_id,
        recipient_name: cleanRecipient,
        email: email ? email.trim() : null,
        issuer: cleanIssuer,
        event_or_course: cleanEvent,
        issue_date: cleanDate,
        category: cleanCategory,
        template_theme: templateTheme,
        sha256_hash: sha256Hash,
        kms_signature,
        metadata_signature,
        s3_key: s3Key,
        status: 'ACTIVE',
        issued_by: actor
    });

    await db.putAuditLog({
        cert_id,
        verdict: 'ISSUED',
        verification_mode: 'DUAL_KMS_SIGNED',
        uploaded_sha256: sha256Hash,
        qr_cert_id: cert_id,
        hash_match: true,
        kms_verified: true,
        extracted_metadata: {
            recipient_name: certificate.recipient_name,
            email: certificate.email,
            issuer: certificate.issuer,
            event_or_course: certificate.event_or_course,
            issue_date: certificate.issue_date,
            category: certificate.category,
            template_theme: templateTheme,
            verification_url: verificationUrl,
            s3_key: s3Key
        },
        forensic_notes: `Certificate ${cert_id} dual-signed via KMS ECDSA_SHA_256 (artifact + canonical metadata), theme=${templateTheme}, stored in S3 (${s3Key}), and registered in DynamoDB.`,
        actor
    });

    return { certificate, pngBuffer, presignedUrl };
}

function parseBulkRecipients(recipients, csvText, defaultIssuer, defaultCategory, defaultTheme = 'university_gold') {
    if (Array.isArray(recipients) && recipients.length > 0) {
        return recipients.map((r) => ({
            recipient_name: String(r.recipient_name || '').trim(),
            email: String(r.email || '').trim(),
            event_or_course: String(r.event_or_course || '').trim(),
            issue_date: String(r.issue_date || new Date().toISOString().slice(0, 10)).trim(),
            issuer: String(r.issuer || defaultIssuer || 'VerifAI Campus Authority').trim(),
            category: String(r.category || defaultCategory || 'OFFICIAL CREDENTIAL').trim(),
            template_theme: String(r.template_theme || defaultTheme || 'university_gold').trim()
        }));
    }

    const raw = String(csvText || '').trim();
    if (!raw) return [];

    if (raw.startsWith('[') || raw.startsWith('{')) {
        const parsed = JSON.parse(raw);
        const arr = Array.isArray(parsed) ? parsed : [parsed];
        return parseBulkRecipients(arr, null, defaultIssuer, defaultCategory, defaultTheme);
    }

    const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length === 0) return [];

    const firstLower = lines[0].toLowerCase();
    const startIdx = firstLower.includes('recipient_name') || firstLower.includes('email') ? 1 : 0;

    return lines.slice(startIdx).map((line) => {
        const cols = line.split(',').map((c) => c.trim().replace(/^"|"$/g, ''));
        return {
            recipient_name: cols[0] || '',
            email: cols[1] || '',
            event_or_course: cols[2] || '',
            issue_date: cols[3] || new Date().toISOString().slice(0, 10),
            issuer: cols[4] || defaultIssuer || 'VerifAI Campus Authority',
            category: cols[5] || defaultCategory || 'OFFICIAL CREDENTIAL',
            template_theme: cols[6] || defaultTheme || 'university_gold'
        };
    });
}

// ==================== COGNITO AUTH ENDPOINTS ====================

router.post('/auth/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        if (!username || !password) {
            return res.status(400).json({ error: 'Username/email and password are required.' });
        }

        const result = await loginWithCognito(username.trim(), password);
        if (result.challengeName) {
            return res.json({
                success: true,
                challengeName: result.challengeName,
                session: result.session
            });
        }

        const claims = decodeJwtPayload(result.idToken);
        pushTelemetry('AUTH_LOGIN', `Cognito issuer authenticated: ${claims.email || claims['cognito:username'] || username}`);

        res.json({
            success: true,
            idToken: result.idToken,
            accessToken: result.accessToken,
            expiresIn: result.expiresIn,
            user: {
                sub: claims.sub,
                email: claims.email || null,
                username: claims['cognito:username'] || claims.email || username
            }
        });
    } catch (err) {
        console.error('[COGNITO_LOGIN_ERROR]', err);
        res.status(401).json({ error: err.message });
    }
});

router.post('/auth/respond-challenge', async (req, res) => {
    try {
        const { username, newPassword, session } = req.body;
        if (!username || !newPassword || !session) {
            return res.status(400).json({ error: 'username, newPassword, and session are required.' });
        }

        const result = await respondNewPasswordChallenge(username.trim(), newPassword, session);
        const claims = decodeJwtPayload(result.idToken);

        res.json({
            success: true,
            idToken: result.idToken,
            accessToken: result.accessToken,
            expiresIn: result.expiresIn,
            user: {
                sub: claims.sub,
                email: claims.email || null,
                username: claims['cognito:username'] || claims.email || username
            }
        });
    } catch (err) {
        res.status(401).json({ error: err.message });
    }
});

router.post('/auth/signup', async (req, res) => {
    try {
        const { username, email, password, name } = req.body;
        const resolvedUsername = (username || email || '').trim();
        if (!resolvedUsername || !password) {
            return res.status(400).json({ error: 'Email/username and password are required.' });
        }

        const result = await signUpWithCognito({
            username: resolvedUsername,
            email: (email || resolvedUsername).trim(),
            password,
            name: name ? name.trim() : undefined
        });

        pushTelemetry('AUTH_SIGNUP', `Cognito issuer registered: ${resolvedUsername} (confirmed=${result.userConfirmed})`);
        res.status(201).json({ success: true, ...result });
    } catch (err) {
        console.error('[COGNITO_SIGNUP_ERROR]', err);
        res.status(400).json({ error: err.message });
    }
});

router.post('/auth/confirm', async (req, res) => {
    try {
        const { username, code } = req.body;
        if (!username || !code) {
            return res.status(400).json({ error: 'Username/email and confirmation code are required.' });
        }

        const result = await confirmSignUpWithCognito(username.trim(), code.trim());
        res.json({ success: true, ...result });
    } catch (err) {
        res.status(400).json({ error: err.message });
    }
});

// ==================== PROTECTED ISSUER ENDPOINTS ====================

// 1. Single Certificate Issuance (Cognito Protected)
router.post('/certificates/issue', requireCognitoIssuer, async (req, res) => {
    try {
        const { recipient_name, email, issuer, event_or_course, issue_date, category, template_theme } = req.body;

        if (!recipient_name || !issuer || !event_or_course || !issue_date) {
            return res.status(400).json({
                error: 'Missing required fields: recipient_name, issuer, event_or_course, and issue_date are required.'
            });
        }

        const actor = req.issuerUser?.email || req.issuerUser?.username || 'COGNITO_ISSUER';
        const { certificate, pngBuffer, presignedUrl } = await mintAndPersistCertificate({
            recipient_name,
            email,
            issuer,
            event_or_course,
            issue_date,
            category,
            template_theme,
            actor
        });

        pushTelemetry('CERT_ISSUED', `Issued ${certificate.cert_id} [${certificate.template_theme}] for ${certificate.recipient_name} (Dual KMS + S3 + DynamoDB)`);

        res.status(201).json({
            success: true,
            certificate,
            presignedUrl,
            pngBase64: pngBuffer.toString('base64')
        });
    } catch (err) {
        console.error('[ISSUE_CERT_ERROR]', err);
        pushTelemetry('ERROR', `Certificate issuance failed: ${err.message}`);
        res.status(500).json({ error: err.message });
    }
});

// 2. Bulk Issuance & SES / Step Functions Delivery (Cognito Protected)
router.post('/certificates/bulk', requireCognitoIssuer, async (req, res) => {
    try {
        const { recipients, csvText, defaultIssuer, defaultCategory, defaultTheme, template_theme } = req.body;
        const resolvedDefaultTheme = template_theme || defaultTheme || 'university_gold';
        const parsed = parseBulkRecipients(recipients, csvText, defaultIssuer, defaultCategory, resolvedDefaultTheme);

        if (parsed.length === 0) {
            return res.status(400).json({
                error: 'No valid recipients provided. Supply CSV rows (recipient_name, email, event_or_course, issue_date) or a JSON array.'
            });
        }

        const invalid = parsed.find((r) => !r.recipient_name || !r.event_or_course || !r.issue_date);
        if (invalid) {
            return res.status(400).json({
                error: 'Each bulk record requires recipient_name, event_or_course, and issue_date.'
            });
        }

        const actor = req.issuerUser?.email || req.issuerUser?.username || 'COGNITO_ISSUER';

        // Trigger Step Functions if STEP_FUNCTIONS_ARN is configured
        if (process.env.STEP_FUNCTIONS_ARN) {
            const sfnExecution = await startStepFunctionsBulk({
                recipients: parsed,
                requestedBy: actor,
                requestedAt: new Date().toISOString()
            });

            await db.putAuditLog({
                verdict: 'BULK_STEP_FUNCTION',
                forensic_notes: `Started Step Functions bulk execution ${sfnExecution.executionArn} for ${parsed.length} recipients.`,
                actor
            });

            pushTelemetry('BULK_SFN', `Triggered Step Functions execution ${sfnExecution.executionArn} (${parsed.length} items)`);

            return res.status(202).json({
                success: true,
                mode: 'STEP_FUNCTIONS',
                executionArn: sfnExecution.executionArn,
                startDate: sfnExecution.startDate,
                count: parsed.length
            });
        }

        // Deterministic multi-step Node state machine:
        // Mint PNG+QR -> KMS Sign -> S3 Upload (+ Presign) -> DynamoDB Put -> SES SendEmail (sandbox fallback)
        const results = [];
        for (const row of parsed) {
            try {
                const { certificate, presignedUrl } = await mintAndPersistCertificate({
                    ...row,
                    actor
                });

                const emailOutcome = await sendCertificateEmail({
                    toEmail: row.email,
                    recipientName: certificate.recipient_name,
                    issuer: certificate.issuer,
                    eventOrCourse: certificate.event_or_course,
                    certId: certificate.cert_id,
                    presignedUrl
                });

                if (emailOutcome.sandboxFallback) {
                    pushTelemetry('SES_SANDBOX_FALLBACK', `SES skipped/sandbox for ${row.email} (${certificate.cert_id}): ${emailOutcome.reason}`);
                } else if (emailOutcome.sent) {
                    pushTelemetry('SES_SENT', `Email delivered to ${row.email} for ${certificate.cert_id} (MessageId=${emailOutcome.messageId})`);
                }

                results.push({
                    success: true,
                    cert_id: certificate.cert_id,
                    recipient_name: certificate.recipient_name,
                    email: row.email || null,
                    s3_key: certificate.s3_key,
                    presignedUrl,
                    steps: {
                        mint_qr: 'DONE',
                        kms_sign: 'DONE',
                        s3_upload: 'DONE',
                        dynamodb_put: 'DONE',
                        ses_email: emailOutcome.sent
                            ? 'SENT'
                            : emailOutcome.sandboxFallback
                            ? `SANDBOX_FALLBACK (${emailOutcome.reason})`
                            : 'SKIPPED'
                    }
                });
            } catch (itemErr) {
                results.push({
                    success: false,
                    recipient_name: row.recipient_name,
                    email: row.email || null,
                    error: itemErr.message
                });
            }
        }

        pushTelemetry('BULK_COMPLETE', `Bulk Node state machine processed ${results.length} certificate(s).`);

        res.status(201).json({
            success: true,
            mode: 'NODE_STATE_MACHINE',
            count: results.length,
            results
        });
    } catch (err) {
        console.error('[BULK_ISSUE_ERROR]', err);
        res.status(500).json({ error: err.message });
    }
});

// 3. Immutable Status Update (Cognito Protected)
router.patch('/certificates/:certId/status', requireCognitoIssuer, async (req, res) => {
    try {
        const { certId } = req.params;
        const { status, reason } = req.body;
        const normalizedStatus = String(status || '').toUpperCase();

        if (!['ACTIVE', 'FLAGGED', 'REVOKED'].includes(normalizedStatus)) {
            return res.status(400).json({ error: 'Invalid status. Allowed values: ACTIVE, FLAGGED, REVOKED.' });
        }

        const cleanReason = (reason || `Status updated to ${normalizedStatus} by authorized issuer.`).trim();
        const actor = req.issuerUser?.email || req.issuerUser?.username || 'COGNITO_ISSUER';

        const certificate = await db.updateCertificateStatus(certId, normalizedStatus, cleanReason);
        if (!certificate) {
            return res.status(404).json({ error: `Certificate ${certId} not found in DynamoDB registry.` });
        }

        const auditRecord = await db.putAuditLog({
            cert_id: certificate.cert_id,
            verdict: normalizedStatus,
            uploaded_sha256: certificate.sha256_hash,
            qr_cert_id: certificate.cert_id,
            hash_match: true,
            kms_verified: Boolean(certificate.kms_signature),
            extracted_metadata: {
                recipient_name: certificate.recipient_name,
                issuer: certificate.issuer,
                event_or_course: certificate.event_or_course
            },
            forensic_notes: cleanReason,
            actor
        });

        pushTelemetry('STATUS_UPDATE', `${certId} marked ${normalizedStatus} by ${actor}: ${cleanReason}`);

        res.json({
            success: true,
            certificate,
            auditRecord
        });
    } catch (err) {
        console.error('[STATUS_UPDATE_ERROR]', err);
        res.status(500).json({ error: err.message });
    }
});

// ==================== PUBLIC READ & VERIFICATION ENDPOINTS ====================

// 4. List all issued certificates + live metrics (Public)
router.get('/certificates', async (req, res) => {
    try {
        const search = (req.query.search || '').trim();
        const [certificates, metrics] = await Promise.all([
            db.listCertificates(search),
            db.getMetrics()
        ]);

        // Strip raw kms_signature length noise or expose fingerprint preview safely
        res.json({
            success: true,
            certificates,
            metrics
        });
    } catch (err) {
        console.error('[GET_CERTIFICATES_ERROR]', err);
        res.status(500).json({ error: `DynamoDB query failed: ${err.message}` });
    }
});

// 5. Generate short-lived S3 presigned URL for an existing certificate
router.get('/certificates/:certId/presign', async (req, res) => {
    try {
        const cert = await db.getCertificateById(req.params.certId);
        if (!cert || !cert.s3_key) {
            return res.status(404).json({ error: 'Certificate or S3 artifact not found.' });
        }
        const presignedUrl = await getCertificatePresignedUrl(cert.s3_key, 900);
        res.json({ success: true, presignedUrl, s3_key: cert.s3_key });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// 5B. Public single certificate registry verification lookup (?cert=<cert_id>)
router.get('/certificates/:certId', async (req, res) => {
    try {
        const certId = String(req.params.certId || '').trim();
        const cert = await db.getCertificateById(certId);
        if (!cert) {
            return res.status(404).json({
                success: false,
                found: false,
                cert_id: certId,
                error: `Certificate ${certId} not found in DynamoDB registry.`
            });
        }

        let metadataKmsCheck = null;
        if (cert.metadata_signature) {
            metadataKmsCheck = await verifyMetadataWithKms(cert, cert.metadata_signature);
        }

        let presignedUrl = null;
        if (cert.s3_key) {
            try {
                presignedUrl = await getCertificatePresignedUrl(cert.s3_key, 900);
            } catch {
                presignedUrl = null;
            }
        }

        res.json({
            success: true,
            found: true,
            certificate: cert,
            metadataKmsCheck,
            presignedUrl
        });
    } catch (err) {
        console.error('[GET_CERTIFICATE_BY_ID_ERROR]', err);
        res.status(500).json({ error: err.message });
    }
});

// 6. Two-Layer Certificate Verification (Public) — Track 4 Real Paper 3-Tier Waterfall
// Layer 1: PDF->PNG + SHA-256 + QR + DynamoDB Lookup + Dual KMS VerifyCommand (Artifact + Metadata)
// Layer 2: Groq qwen/qwen3.8-27b Visual Forensics & Structured Extraction
router.post('/verify', async (req, res) => {
    try {
        const { fileBase64, imageBase64, mimeType, fileName } = req.body;
        const payloadBase64 = fileBase64 || imageBase64;

        if (!payloadBase64) {
            return res.status(400).json({ error: 'No certificate file payload received.' });
        }

        pushTelemetry('VERIFY_START', `Starting Track 4 two-layer verification for ${fileName || 'uploaded document'}`);

        const { imageBuffer, effectiveMimeType, convertedFromPdf } = await normalizeUploadedDocument(payloadBase64, mimeType);
        if (convertedFromPdf) {
            pushTelemetry('PDF_CONVERTED', `Converted PDF page 1 to PNG (${imageBuffer.length} bytes) via pdf-to-png-converter.`);
        }

        // Layer 1: SHA-256 + QR Decode + DynamoDB Lookup
        const uploadedSha256 = computeSha256(imageBuffer);
        const qrResult = await decodeQrFromImage(imageBuffer, effectiveMimeType);
        const qrCertId = qrResult ? qrResult.certId : null;
        const qrUrl = qrResult ? qrResult.qrUrl : null;
        const qrRaw = qrResult ? qrResult.raw : null;

        let registryCert = null;
        if (qrCertId) {
            registryCert = await db.getCertificateById(qrCertId);
        }
        if (!registryCert) {
            registryCert = await db.findCertificateBySha256(uploadedSha256);
        }

        pushTelemetry('LAYER1_DYNAMODB', `SHA-256=${uploadedSha256.slice(0, 16)}... | QR_ID=${qrCertId || 'NONE'} | IN_DDB=${Boolean(registryCert)}`);

        // Layer 2: Groq qwen/qwen3.8-27b Visual Forensics
        const { visionBase64, visionMimeType } = await prepareImageForVision(imageBuffer, effectiveMimeType);
        let aiResult;
        try {
            aiResult = await evaluateCertificate(visionMimeType, visionBase64);
            pushTelemetry('LAYER2_AI', `Groq ${aiResult.model} completed in ${aiResult.latencyMs}ms | Score=${aiResult.parsed.visual_integrity_score} | Visual=${aiResult.parsed.visual_status}`);
        } catch (aiErr) {
            const l1RevokedOrFlagged =
                registryCert && ['REVOKED', 'FLAGGED'].includes(registryCert.status);

            if (!l1RevokedOrFlagged) {
                throw aiErr;
            }

            pushTelemetry('LAYER2_WARN', `Layer 2 AI skipped (${aiErr.message}); Layer 1 already determined ${registryCert.status}.`);
            aiResult = {
                model: MODEL_ID,
                latencyMs: 0,
                rawText: `[LAYER 2 SKIPPED DUE TO GATEWAY LIMIT]: ${aiErr.message}`,
                parsed: {
                    recipient_name: registryCert.recipient_name,
                    issuer: registryCert.issuer,
                    event_or_course: registryCert.event_or_course,
                    issue_date: registryCert.issue_date,
                    credential_id: registryCert.cert_id,
                    category: registryCert.category || 'Registered Certificate',
                    visual_integrity_score: 0,
                    visual_notes: `Layer 2 AI forensics unavailable (${aiErr.message}); verdict enforced by Layer 1 DynamoDB ${registryCert.status} status.`,
                    visual_status: 'PASS',
                    tampering_indicators: [],
                    document_type: registryCert.category || 'Registered Certificate',
                    cert_id: registryCert.cert_id,
                    forensic_notes: `Layer 2 AI forensics unavailable (${aiErr.message}); verdict enforced by Layer 1 DynamoDB ${registryCert.status} status.`,
                    confidence_level: 0
                }
            };
        }

        const extracted = aiResult.parsed;
        const printedCertId = extracted.credential_id || extracted.cert_id || null;

        // Fallback DynamoDB lookup using AI-extracted printed credential_id
        if (!registryCert && printedCertId) {
            registryCert = await db.getCertificateById(String(printedCertId).trim());
        }

        const inRegistry = Boolean(registryCert);
        const hashMatch = inRegistry ? uploadedSha256 === registryCert.sha256_hash : null;
        const idMismatch =
            Boolean(qrCertId && printedCertId) &&
            qrCertId.toUpperCase() !== String(printedCertId).trim().toUpperCase();
        const visualAnomaly = extracted.visual_status === 'ANOMALY';

        // 3-Tier Verification Waterfall
        const verdictReasons = [];
        let verdict = 'UNVERIFIED';
        let verificationMode = 'EXTERNAL_UNREGISTERED';
        let kmsStatus = 'NOT_IN_REGISTRY';
        let kmsVerified = null;
        let kmsReason = null;
        let kmsCheckType = 'NONE';
        let artifactKmsCheck = null;
        let metadataKmsCheck = null;
        let fieldComparison = null;

        if (!inRegistry) {
            // Tier (d): External / Unregistered Certificate
            verdict = 'UNVERIFIED';
            verificationMode = 'EXTERNAL_UNREGISTERED';
            kmsStatus = 'NOT_IN_REGISTRY';
            kmsVerified = null;
            verdictReasons.push(
                qrCertId
                    ? `Certificate ID "${qrCertId}" was not found in DynamoDB (${db.CERT_TABLE}). Layer 2 visual forensics and metadata extraction completed.`
                    : `No matching Certificate ID or SHA-256 digest found in DynamoDB (${db.CERT_TABLE}). Layer 2 visual forensics and metadata extraction completed.`
            );
            if (visualAnomaly) {
                const details = extracted.tampering_indicators && extracted.tampering_indicators.length
                    ? extracted.tampering_indicators.join('; ')
                    : extracted.visual_notes;
                verdictReasons.push(`Layer 2 visual forensics flagged potential anomalies: ${details}`);
            }
        } else if (registryCert.status === 'REVOKED' || registryCert.status === 'FLAGGED') {
            // Tier (a): Revoked or Flagged in DynamoDB
            verdict = 'TAMPERED';
            verificationMode = registryCert.status === 'REVOKED' ? 'REGISTRY_REVOKED' : 'REGISTRY_FLAGGED';
            kmsStatus = registryCert.kms_signature || registryCert.metadata_signature ? 'REVOKED' : 'NOT_SIGNED';
            kmsVerified = false;
            verdictReasons.push(
                `DynamoDB registry status for ${registryCert.cert_id} is ${registryCert.status}${registryCert.status_reason ? ` (${registryCert.status_reason})` : ''}.`
            );
        } else if (hashMatch) {
            // Tier (b): Exact Digital Artifact (SHA-256 matches DynamoDB)
            kmsCheckType = 'ARTIFACT_SHA256';
            if (registryCert.kms_signature) {
                artifactKmsCheck = await verifyDigestWithKms(uploadedSha256, registryCert.kms_signature);
                pushTelemetry('LAYER1_KMS_ARTIFACT', `KMS Artifact VerifyCommand=${artifactKmsCheck.status} for ${registryCert.cert_id}`);
                kmsStatus = artifactKmsCheck.verified ? 'VERIFIED' : 'INVALID';
                kmsVerified = artifactKmsCheck.verified;
                kmsReason = artifactKmsCheck.reason;
            } else {
                kmsStatus = 'NOT_SIGNED';
                kmsVerified = null;
                kmsReason = 'No kms_signature stored on legacy registry record.';
            }

            if (kmsStatus === 'INVALID') {
                verdict = 'TAMPERED';
                verificationMode = 'KMS_SIGNATURE_INVALID';
                verdictReasons.push(
                    `AWS KMS artifact signature invalid (${kmsReason || 'ECDSA_SHA_256 digest mismatch'}).`
                );
            } else if (idMismatch) {
                verdict = 'TAMPERED';
                verificationMode = 'CONTENT_MISMATCH';
                verdictReasons.push(`QR Certificate ID (${qrCertId}) does not match printed Credential ID (${printedCertId}).`);
            } else if (visualAnomaly) {
                verdict = 'TAMPERED';
                verificationMode = 'VISUAL_FORENSIC_ANOMALY';
                const details = extracted.tampering_indicators && extracted.tampering_indicators.length
                    ? extracted.tampering_indicators.join('; ')
                    : extracted.visual_notes;
                verdictReasons.push(`AI visual forensic anomaly detected: ${details}`);
            } else {
                verdict = 'AUTHENTIC';
                verificationMode = 'EXACT_DIGITAL_ARTIFACT';
                verdictReasons.push(
                    kmsStatus === 'VERIFIED'
                        ? `Exact SHA-256 match with DynamoDB record ${registryCert.cert_id} (ACTIVE), AWS KMS ECDSA_SHA_256 artifact signature VERIFIED, and Layer 2 visual forensics passed.`
                        : `Exact SHA-256 match with legacy DynamoDB record ${registryCert.cert_id} (ACTIVE) and Layer 2 visual forensics passed.`
                );
            }
        } else {
            // Tier (c): Raw file SHA-256 differs (Physical paper scan, phone/webcam photo, or modified file)
            kmsCheckType = 'METADATA_CANONICAL_JSON';
            if (registryCert.metadata_signature) {
                metadataKmsCheck = await verifyMetadataWithKms(registryCert, registryCert.metadata_signature);
                pushTelemetry('LAYER1_KMS_METADATA', `KMS Metadata VerifyCommand=${metadataKmsCheck.status} for ${registryCert.cert_id}`);
                kmsStatus = metadataKmsCheck.verified ? 'VERIFIED' : 'INVALID';
                kmsVerified = metadataKmsCheck.verified;
                kmsReason = metadataKmsCheck.reason;
            } else {
                kmsStatus = 'NOT_SIGNED';
                kmsVerified = false;
                kmsReason = 'Registry record lacks metadata_signature for physical rescan verification.';
            }

            fieldComparison = compareSignedFields(registryCert, extracted);

            if (kmsStatus !== 'VERIFIED') {
                verdict = 'TAMPERED';
                verificationMode = !fieldComparison.allMatched || idMismatch ? 'CONTENT_MISMATCH' : 'METADATA_SIGNATURE_INVALID';
                verdictReasons.push(
                    `Raw file SHA-256 differs from issued artifact and KMS metadata_signature check returned ${kmsStatus}${kmsReason ? ` (${kmsReason})` : ''}.`
                );
            }
            if (!fieldComparison.allMatched) {
                verdict = 'TAMPERED';
                verificationMode = 'CONTENT_MISMATCH';
                const diffSummary = fieldComparison.mismatches
                    .map((m) => `${m.label}: expected "${m.expected || 'N/A'}" vs extracted "${m.extracted || 'UNREADABLE'}"`)
                    .join('; ');
                verdictReasons.push(`Physical/rescan content mismatch against KMS-signed DynamoDB record: ${diffSummary}.`);
            }
            if (idMismatch) {
                verdict = 'TAMPERED';
                verificationMode = 'CONTENT_MISMATCH';
                verdictReasons.push(`QR Certificate ID (${qrCertId}) does not match printed Credential ID (${printedCertId}).`);
            }
            if (visualAnomaly) {
                verdict = 'TAMPERED';
                if (verificationMode === 'EXTERNAL_UNREGISTERED') {
                    verificationMode = 'VISUAL_FORENSIC_ANOMALY';
                }
                const details = extracted.tampering_indicators && extracted.tampering_indicators.length
                    ? extracted.tampering_indicators.join('; ')
                    : extracted.visual_notes;
                verdictReasons.push(`AI visual forensic anomaly detected: ${details}`);
            }

            if (verdict !== 'TAMPERED') {
                verdict = 'AUTHENTIC';
                verificationMode = 'VERIFIED_PHYSICAL_RESCAN';
                verdictReasons.push(
                    `Raw file SHA-256 differed (physical scan/camera frame), but canonical metadata_signature verified via AWS KMS ECDSA_SHA_256 and all signed fields matched DynamoDB record ${registryCert.cert_id} (ACTIVE).`
                );
            }
        }

        const resolvedCertId = registryCert ? registryCert.cert_id : (qrCertId || printedCertId || null);

        const auditRecord = await db.putAuditLog({
            cert_id: resolvedCertId,
            verdict,
            verification_mode: verificationMode,
            uploaded_sha256: uploadedSha256,
            qr_cert_id: qrCertId,
            hash_match: hashMatch,
            kms_verified: kmsVerified,
            extracted_metadata: extracted,
            forensic_notes: verdictReasons.join(' '),
            ai_raw_response: aiResult.rawText,
            actor: 'VERIFAI_ENGINE'
        });

        pushTelemetry('VERIFY_COMPLETE', `Verdict=${verdict} | Mode=${verificationMode} | KMS=${kmsStatus} | AuditID=${auditRecord.audit_id}`);

        res.json({
            success: true,
            verdict,
            verification_mode: verificationMode,
            verdictReasons,
            layer1: {
                inRegistry,
                hashMatch,
                kmsVerified,
                kmsStatus,
                kmsReason,
                kmsCheckType,
                artifactKmsStatus: artifactKmsCheck ? artifactKmsCheck.status : (registryCert?.kms_signature ? 'SKIPPED_RESCAN' : 'NOT_SIGNED'),
                metadataKmsStatus: metadataKmsCheck ? metadataKmsCheck.status : (registryCert?.metadata_signature ? 'AVAILABLE' : 'NOT_SIGNED'),
                uploadedSha256,
                registrySha256: registryCert ? registryCert.sha256_hash : null,
                s3Key: registryCert ? registryCert.s3_key || null : null,
                qrCertId,
                qrUrl,
                qrRaw,
                registryCert,
                convertedFromPdf,
                fieldComparisons: fieldComparison ? fieldComparison.comparisons : null
            },
            layer2: {
                model: aiResult.model,
                latencyMs: aiResult.latencyMs,
                extracted,
                visualStatus: extracted.visual_status,
                visualIntegrityScore: extracted.visual_integrity_score,
                visualNotes: extracted.visual_notes,
                tamperingIndicators: extracted.tampering_indicators,
                forensicNotes: extracted.visual_notes,
                confidenceLevel: extracted.visual_integrity_score,
                rawText: aiResult.rawText
            },
            auditRecord,
            previewPngBase64: convertedFromPdf ? imageBuffer.toString('base64') : null
        });
    } catch (err) {
        console.error('[VERIFY_ERROR]', err);
        pushTelemetry('ERROR', `Verification error: ${err.message}`);
        res.status(500).json({ error: err.message });
    }
});

// 7. Immutable Human Review Note (Public / Reviewer)
router.post('/audits/review', async (req, res) => {
    try {
        const { cert_id, verdict, notes, actor } = req.body;
        const allowed = ['HUMAN_VERIFIED', 'HUMAN_REVIEW'];
        const normalizedVerdict = allowed.includes(String(verdict || '').toUpperCase())
            ? String(verdict).toUpperCase()
            : 'HUMAN_REVIEW';

        const cleanNotes = (notes || 'Human reviewer logged manual inspection note.').trim();
        const reviewer = (actor || 'HUMAN_REVIEWER').trim();

        const auditRecord = await db.putAuditLog({
            cert_id: cert_id || null,
            verdict: normalizedVerdict,
            forensic_notes: cleanNotes,
            actor: reviewer
        });

        pushTelemetry('HUMAN_REVIEW', `Human review logged for ${cert_id || 'unregistered document'} (${auditRecord.audit_id})`);
        res.status(201).json({ success: true, auditRecord });
    } catch (err) {
        console.error('[HUMAN_REVIEW_ERROR]', err);
        res.status(500).json({ error: err.message });
    }
});

// 8. Immutable Audit Archives (Public)
router.get('/audits', async (_req, res) => {
    try {
        const audits = await db.listAuditLogs(100);
        res.json({ success: true, audits });
    } catch (err) {
        console.error('[GET_AUDITS_ERROR]', err);
        res.status(500).json({ error: `Failed to load DynamoDB audit logs: ${err.message}` });
    }
});

// 9. System Telemetry Logs (Public)
router.get('/logs', async (_req, res) => {
    try {
        const recentAudits = await db.listAuditLogs(25);
        res.json({
            success: true,
            logs: telemetryRing,
            recentAudits
        });
    } catch (err) {
        res.json({
            success: true,
            logs: telemetryRing,
            recentAudits: []
        });
    }
});

module.exports = router;
