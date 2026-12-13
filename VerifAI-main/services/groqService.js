require('dotenv').config();

const MODEL_ID = 'qwen/qwen3.8-27b';

function clampScore(value, fallback = 85) {
    const num = Number(value);
    if (!Number.isFinite(num)) return fallback;
    return Math.max(0, Math.min(100, Math.round(num)));
}

function normalizeNullableString(value) {
    if (value === null || value === undefined) return null;
    const str = String(value).trim();
    if (!str || /^(null|none|n\/a|unknown)$/i.test(str)) return null;
    return str;
}

function parseForensicJson(cleanText) {
    const jsonMatch = cleanText.match(/\{[\s\S]*\}/);
    if (jsonMatch) {
        try {
            const obj = JSON.parse(jsonMatch[0]);
            const visualStatus = String(obj.visual_status || 'PASS').toUpperCase() === 'ANOMALY' ? 'ANOMALY' : 'PASS';
            const credentialId = normalizeNullableString(obj.credential_id || obj.cert_id);
            const category = normalizeNullableString(obj.category || obj.document_type) || 'Certificate Document';
            const visualScore = clampScore(
                obj.visual_integrity_score ?? obj.confidence_level,
                visualStatus === 'ANOMALY' ? 35 : 90
            );
            const visualNotes =
                normalizeNullableString(obj.visual_notes || obj.forensic_notes) ||
                (visualStatus === 'ANOMALY'
                    ? 'Visual forensic inspection flagged potential typography, alignment, or seal anomalies.'
                    : 'Typography, baseline alignment, and official seal/signature appear consistent with an authentic credential.');

            return {
                recipient_name: normalizeNullableString(obj.recipient_name),
                issuer: normalizeNullableString(obj.issuer),
                event_or_course: normalizeNullableString(obj.event_or_course),
                issue_date: normalizeNullableString(obj.issue_date),
                credential_id: credentialId,
                category,
                visual_integrity_score: visualScore,
                visual_notes: visualNotes,
                visual_status: visualStatus,
                tampering_indicators: Array.isArray(obj.tampering_indicators) ? obj.tampering_indicators : [],
                // Backward-compatible aliases
                document_type: category,
                cert_id: credentialId,
                forensic_notes: visualNotes,
                confidence_level: visualScore
            };
        } catch {
            // Fall back to heuristic parsing below
        }
    }

    const hasAnomaly = /\b(ANOMALY|TAMPERED|FORGED|EDITED|SUSPICIOUS)\b/i.test(cleanText);
    const fallbackNotes = cleanText.slice(0, 600) || 'Visual inspection could not be parsed cleanly.';
    const fallbackScore = hasAnomaly ? 40 : 70;
    return {
        recipient_name: null,
        issuer: null,
        event_or_course: null,
        issue_date: null,
        credential_id: null,
        category: 'Certificate Document',
        visual_integrity_score: fallbackScore,
        visual_notes: fallbackNotes,
        visual_status: hasAnomaly ? 'ANOMALY' : 'PASS',
        tampering_indicators: hasAnomaly ? ['Unstructured forensic output flagged potential anomaly'] : [],
        document_type: 'Certificate Document',
        cert_id: null,
        forensic_notes: fallbackNotes,
        confidence_level: fallbackScore
    };
}

/**
 * Layer 2 AI Visual Forensics using qwen/qwen3.8-27b on Groq LPU.
 */
async function evaluateCertificate(mimeType, imageBase64) {
    const secureKey = process.env.GROQ_API_KEY;
    if (!secureKey) {
        throw new Error('CRITICAL: Server GROQ_API_KEY is missing in .env file.');
    }

    const prompt = `You are a digital and physical document forensic analyst for VerifAI, specializing in campus and event certificates (university degrees, internship letters, hackathon awards, and workshop certificates), including both original digital files and printed/scanned or photographed paper certificates.

Inspect the attached certificate image carefully and perform two tasks:
1. Extract the visible certificate metadata accurately. Read recipient_name, issuer, event_or_course, issue_date, credential_id, and category verbatim from the image.
2. Perform visual tampering forensics: inspect typography consistency within each field, text baseline alignment, official seal/stamp and signature integrity, and signs of spliced/overwritten/cloned regions. Do NOT flag natural physical paper texture, camera perspective, mild print grain, lighting glare, clean digital typography, or QR codes as tampering.

Respond strictly with a single valid JSON object (no markdown outside the JSON) using these exact keys:
{
  "recipient_name": "string or null",
  "issuer": "string or null",
  "event_or_course": "string or null",
  "issue_date": "string or null",
  "credential_id": "string or null (any visible Certificate ID such as VFAI-XXXX-XXXXXXXX)",
  "category": "string (e.g. Degree Certificate, Internship Letter, Hackathon Certificate, Workshop Certificate)",
  "visual_integrity_score": 0-100,
  "visual_notes": "concise 2-3 sentence assessment covering typography, alignment, and seal/signature check",
  "visual_status": "PASS or ANOMALY",
  "tampering_indicators": ["array of specific visual anomalies found, or empty array [] if clean"]
}`;

    const startedAt = Date.now();
    const response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
        method: 'POST',
        headers: {
            'Authorization': `Bearer ${secureKey}`,
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            model: MODEL_ID,
            messages: [
                {
                    role: 'user',
                    content: [
                        { type: 'text', text: prompt },
                        {
                            type: 'image_url',
                            image_url: {
                                url: `data:${mimeType};base64,${imageBase64}`
                            }
                        }
                    ]
                }
            ],
            temperature: 0.1
        })
    });

    const data = await response.json();
    const latencyMs = Date.now() - startedAt;

    if (!data.choices || !data.choices[0] || !data.choices[0].message) {
        console.error('[GROQ_API_ERROR]:', JSON.stringify(data, null, 2));
        throw new Error(data.error ? data.error.message : 'Groq API returned an invalid structure.');
    }

    const rawContent = data.choices[0].message.content || '';
    const cleanContent = rawContent.replace(/<think>[\s\S]*?<\/think>\n*/g, '').trim();
    const parsed = parseForensicJson(cleanContent);

    return {
        model: MODEL_ID,
        latencyMs,
        rawText: cleanContent,
        parsed
    };
}

// Backward-compatible wrapper signature
async function evaluateDocument(_apiKey, mimeType, imageBase64) {
    const result = await evaluateCertificate(mimeType, imageBase64);
    return result.rawText;
}

module.exports = {
    MODEL_ID,
    evaluateCertificate,
    evaluateDocument
};
