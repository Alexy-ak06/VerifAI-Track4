const crypto = require('crypto');
const { DynamoDBClient, DescribeTableCommand } = require('@aws-sdk/client-dynamodb');
const {
    DynamoDBDocumentClient,
    GetCommand,
    PutCommand,
    UpdateCommand,
    paginateScan
} = require('@aws-sdk/lib-dynamodb');
require('dotenv').config();

const REGION = process.env.AWS_REGION || 'us-east-1';
const CERT_TABLE = process.env.DYNAMODB_CERT_TABLE || 'VerifAI_Certificates';
const AUDIT_TABLE = process.env.DYNAMODB_AUDIT_TABLE || 'VerifAI_AuditLogs';

const rawDynamoClient = new DynamoDBClient({ region: REGION });
const docClient = DynamoDBDocumentClient.from(rawDynamoClient, {
    marshallOptions: {
        removeUndefinedValues: true,
        convertEmptyValues: false
    },
    unmarshallOptions: {
        wrapNumbers: false
    }
});

async function initializeDatabase() {
    try {
        await Promise.all([
            rawDynamoClient.send(new DescribeTableCommand({ TableName: CERT_TABLE })),
            rawDynamoClient.send(new DescribeTableCommand({ TableName: AUDIT_TABLE }))
        ]);
        console.log(`[DYNAMODB] Verified tables: ${CERT_TABLE}, ${AUDIT_TABLE} (region: ${REGION})`);
    } catch (err) {
        console.error(`[DYNAMODB WARNING] Could not verify tables (${CERT_TABLE}, ${AUDIT_TABLE}): ${err.message}`);
        throw err;
    }
}

async function putCertificate(certItem) {
    const item = {
        ...certItem,
        created_at: certItem.created_at || new Date().toISOString()
    };

    await docClient.send(
        new PutCommand({
            TableName: CERT_TABLE,
            Item: item,
            ConditionExpression: 'attribute_not_exists(cert_id)'
        })
    );

    return item;
}

async function getCertificateById(certId) {
    if (!certId) return null;
    const { Item } = await docClient.send(
        new GetCommand({
            TableName: CERT_TABLE,
            Key: { cert_id: String(certId).trim() }
        })
    );
    return Item || null;
}

async function findCertificateBySha256(sha256Hash) {
    if (!sha256Hash) return null;
    for await (const page of paginateScan(
        { client: docClient },
        {
            TableName: CERT_TABLE,
            FilterExpression: 'sha256_hash = :h',
            ExpressionAttributeValues: { ':h': sha256Hash }
        }
    )) {
        if (page.Items && page.Items.length > 0) {
            return page.Items[0];
        }
    }
    return null;
}

async function listCertificates(search = '') {
    const items = [];
    for await (const page of paginateScan({ client: docClient }, { TableName: CERT_TABLE })) {
        if (page.Items) {
            items.push(...page.Items);
        }
    }

    items.sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));

    const query = String(search || '').trim().toLowerCase();
    if (!query) return items;

    return items.filter((item) => {
        return (
            String(item.cert_id || '').toLowerCase().includes(query) ||
            String(item.recipient_name || '').toLowerCase().includes(query) ||
            String(item.issuer || '').toLowerCase().includes(query) ||
            String(item.event_or_course || '').toLowerCase().includes(query) ||
            String(item.email || '').toLowerCase().includes(query)
        );
    });
}

async function updateCertificateStatus(certId, status, statusReason) {
    try {
        const { Attributes } = await docClient.send(
            new UpdateCommand({
                TableName: CERT_TABLE,
                Key: { cert_id: String(certId).trim() },
                ConditionExpression: 'attribute_exists(cert_id)',
                UpdateExpression: 'SET #st = :status, status_reason = :reason, updated_at = :updatedAt',
                ExpressionAttributeNames: {
                    '#st': 'status'
                },
                ExpressionAttributeValues: {
                    ':status': status,
                    ':reason': statusReason,
                    ':updatedAt': new Date().toISOString()
                },
                ReturnValues: 'ALL_NEW'
            })
        );
        return Attributes || null;
    } catch (err) {
        if (err && err.name === 'ConditionalCheckFailedException') {
            return null;
        }
        throw err;
    }
}

async function putAuditLog(entry) {
    const audit_id = entry.audit_id || `AUD-${Date.now()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    const item = {
        audit_id,
        cert_id: entry.cert_id || null,
        verdict: entry.verdict,
        verification_mode: entry.verification_mode || null,
        uploaded_sha256: entry.uploaded_sha256 || null,
        qr_cert_id: entry.qr_cert_id || null,
        hash_match: entry.hash_match ?? null,
        kms_verified: entry.kms_verified ?? null,
        extracted_metadata: entry.extracted_metadata || null,
        forensic_notes: entry.forensic_notes || null,
        ai_raw_response: entry.ai_raw_response || null,
        actor: entry.actor || 'SYSTEM',
        created_at: entry.created_at || new Date().toISOString()
    };

    await docClient.send(
        new PutCommand({
            TableName: AUDIT_TABLE,
            Item: item
        })
    );

    return item;
}

async function listAuditLogs(limit = 100) {
    const items = [];
    for await (const page of paginateScan({ client: docClient }, { TableName: AUDIT_TABLE })) {
        if (page.Items) {
            items.push(...page.Items);
        }
    }

    items.sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));
    return items.slice(0, limit);
}

async function getMetrics() {
    const [certs, audits] = await Promise.all([listCertificates(), listAuditLogs(1000)]);

    const total_issued = certs.length;
    const active_certs = certs.filter((c) => c.status === 'ACTIVE').length;
    const flagged_certs = certs.filter((c) => c.status === 'FLAGGED' || c.status === 'REVOKED').length;

    const verifications = audits.filter((a) => ['AUTHENTIC', 'TAMPERED', 'UNVERIFIED'].includes(a.verdict));
    const total_verifications = verifications.length;
    const authentic_count = verifications.filter((a) => a.verdict === 'AUTHENTIC').length;
    const tampered_count = verifications.filter((a) => a.verdict === 'TAMPERED').length;
    const unverified_count = verifications.filter((a) => a.verdict === 'UNVERIFIED').length;

    return {
        total_issued,
        active_certs,
        flagged_certs,
        total_verifications,
        authentic_count,
        tampered_count,
        unverified_count
    };
}

module.exports = {
    REGION,
    CERT_TABLE,
    AUDIT_TABLE,
    rawDynamoClient,
    docClient,
    initializeDatabase,
    putCertificate,
    getCertificateById,
    findCertificateBySha256,
    listCertificates,
    updateCertificateStatus,
    putAuditLog,
    listAuditLogs,
    getMetrics
};
