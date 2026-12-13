const crypto = require('crypto');
const { createCanvas, loadImage } = require('@napi-rs/canvas');
const { pdfToPng, VerbosityLevel } = require('pdf-to-png-converter');
const {
    buildVerificationUrl,
    generateQrBuffer,
    parseQrPayload,
    decodeQrFromImage
} = require('./qrService');

/**
 * Generates a unique, human-readable Certificate ID.
 */
function generateCertId() {
    const year = new Date().getFullYear();
    const token = crypto.randomBytes(4).toString('hex').toUpperCase();
    return `VFAI-${year}-${token}`;
}

const CERTIFICATE_THEMES = {
    university_gold: {
        key: 'university_gold',
        label: 'University Academic Gold',
        bg: '#fdfbf7',
        headerBg: '#0f172a',
        outerBorder: '#0f172a',
        innerBorder: '#b48a3e',
        issuerColor: '#f8fafc',
        kickerColor: '#e2b96f',
        titleColor: '#0f172a',
        dividerColor: '#b48a3e',
        subtitleColor: '#475569',
        recipientColor: '#0f172a',
        underlineColor: '#cbd5e1',
        bodyColor: '#334155',
        eventColor: '#0369a1',
        metaLabelColor: '#475569',
        metaValColor: '#0f172a',
        certIdColor: '#0369a1',
        sealFill: 'rgba(180, 138, 62, 0.12)',
        sealOuter: '#b48a3e',
        sealInner: '#0f172a',
        sealPrimary: '#0f172a',
        sealAccent: '#b48a3e',
        sealText: '#475569',
        stampBg: '#0f172a',
        stampBorder: '#b48a3e',
        stampText: '#e2b96f',
        qrDark: '#0f172a',
        qrLight: '#ffffff',
        qrFrameBorder: '#0f172a',
        qrLabelColor: '#475569',
        titleFont: 'bold 50px Georgia, serif',
        recipientFont: 'bold 58px Georgia, serif',
        subtitleFont: 'italic 24px Georgia, serif',
        gridPattern: false
    },
    hackathon_dark: {
        key: 'hackathon_dark',
        label: 'Hackathon Cyber Dark',
        bg: '#060b19',
        headerBg: '#0b132b',
        outerBorder: '#00f0ff',
        innerBorder: '#ff007f',
        issuerColor: '#00f0ff',
        kickerColor: '#fcee0a',
        titleColor: '#f8fafc',
        dividerColor: '#ff007f',
        subtitleColor: '#94a3b8',
        recipientColor: '#00f0ff',
        underlineColor: '#1e293b',
        bodyColor: '#cbd5e1',
        eventColor: '#39ff14',
        metaLabelColor: '#94a3b8',
        metaValColor: '#f8fafc',
        certIdColor: '#fcee0a',
        sealFill: 'rgba(0, 240, 255, 0.10)',
        sealOuter: '#00f0ff',
        sealInner: '#ff007f',
        sealPrimary: '#f8fafc',
        sealAccent: '#00f0ff',
        sealText: '#fcee0a',
        stampBg: '#0b132b',
        stampBorder: '#00f0ff',
        stampText: '#00f0ff',
        qrDark: '#060b19',
        qrLight: '#ffffff',
        qrFrameBorder: '#00f0ff',
        qrLabelColor: '#00f0ff',
        titleFont: 'bold 48px Arial, sans-serif',
        recipientFont: 'bold 56px Arial, sans-serif',
        subtitleFont: '22px Arial, sans-serif',
        gridPattern: true
    },
    corporate_blue: {
        key: 'corporate_blue',
        label: 'Corporate Merit Blue',
        bg: '#f8fafc',
        headerBg: '#1e3a8a',
        outerBorder: '#1e3a8a',
        innerBorder: '#64748b',
        issuerColor: '#ffffff',
        kickerColor: '#93c5fd',
        titleColor: '#0f172a',
        dividerColor: '#2563eb',
        subtitleColor: '#475569',
        recipientColor: '#1e3a8a',
        underlineColor: '#cbd5e1',
        bodyColor: '#334155',
        eventColor: '#1d4ed8',
        metaLabelColor: '#64748b',
        metaValColor: '#0f172a',
        certIdColor: '#1e3a8a',
        sealFill: 'rgba(37, 99, 235, 0.10)',
        sealOuter: '#1e3a8a',
        sealInner: '#2563eb',
        sealPrimary: '#0f172a',
        sealAccent: '#1d4ed8',
        sealText: '#475569',
        stampBg: '#1e3a8a',
        stampBorder: '#93c5fd',
        stampText: '#ffffff',
        qrDark: '#0f172a',
        qrLight: '#ffffff',
        qrFrameBorder: '#1e3a8a',
        qrLabelColor: '#475569',
        titleFont: 'bold 48px Arial, sans-serif',
        recipientFont: 'bold 56px Arial, sans-serif',
        subtitleFont: '23px Arial, sans-serif',
        gridPattern: false
    }
};

function resolveTemplateTheme(themeInput) {
    const raw = String(themeInput || '').trim().toLowerCase();
    if (CERTIFICATE_THEMES[raw]) return CERTIFICATE_THEMES[raw];
    if (raw.includes('cyber') || raw.includes('hackathon') || raw.includes('dark')) {
        return CERTIFICATE_THEMES.hackathon_dark;
    }
    if (raw.includes('corporate') || raw.includes('merit') || raw.includes('blue')) {
        return CERTIFICATE_THEMES.corporate_blue;
    }
    return CERTIFICATE_THEMES.university_gold;
}

/**
 * Computes lowercase hex SHA-256 digest of a Buffer.
 */
function computeSha256(buffer) {
    return crypto.createHash('sha256').update(buffer).digest('hex');
}

/**
 * Wraps long text across multiple lines on a 2D canvas context.
 */
function drawWrappedText(ctx, text, x, y, maxWidth, lineHeight) {
    const words = String(text || '').split(/\s+/);
    let line = '';
    let currentY = y;

    for (let i = 0; i < words.length; i++) {
        const testLine = line ? `${line} ${words[i]}` : words[i];
        const metrics = ctx.measureText(testLine);
        if (metrics.width > maxWidth && line) {
            ctx.fillText(line, x, currentY);
            line = words[i];
            currentY += lineHeight;
        } else {
            line = testLine;
        }
    }
    if (line) {
        ctx.fillText(line, x, currentY);
    }
    return currentY;
}

/**
 * Renders a verifiable campus/event PNG certificate with a themed layout,
 * KMS security seal, and an embedded QR code encoding the verification URL,
 * and returns the exact PNG buffer, SHA-256 hash, theme key, and QR URL.
 */
async function generateCertificatePng({
    cert_id,
    recipient_name,
    issuer,
    event_or_course,
    issue_date,
    category = 'OFFICIAL CREDENTIAL',
    template_theme = 'university_gold'
}) {
    const theme = resolveTemplateTheme(template_theme);
    const verificationUrl = buildVerificationUrl(cert_id);
    const width = 1400;
    const height = 980;
    const canvas = createCanvas(width, height);
    const ctx = canvas.getContext('2d');

    // Theme background
    ctx.fillStyle = theme.bg;
    ctx.fillRect(0, 0, width, height);

    if (theme.gridPattern) {
        ctx.save();
        ctx.strokeStyle = 'rgba(0, 240, 255, 0.06)';
        ctx.lineWidth = 1;
        for (let x = 40; x < width; x += 40) {
            ctx.beginPath();
            ctx.moveTo(x, 0);
            ctx.lineTo(x, height);
            ctx.stroke();
        }
        for (let y = 40; y < height; y += 40) {
            ctx.beginPath();
            ctx.moveTo(0, y);
            ctx.lineTo(width, y);
            ctx.stroke();
        }
        ctx.restore();
    }

    // Geometric header band
    ctx.fillStyle = theme.headerBg;
    ctx.fillRect(36, 36, width - 72, 118);

    // Outer & inner ornamental borders
    ctx.strokeStyle = theme.outerBorder;
    ctx.lineWidth = 6;
    ctx.strokeRect(36, 36, width - 72, height - 72);

    ctx.strokeStyle = theme.innerBorder;
    ctx.lineWidth = 2.5;
    ctx.strokeRect(52, 52, width - 104, height - 104);

    // Header text
    ctx.textAlign = 'center';
    ctx.fillStyle = theme.issuerColor;
    ctx.font = 'bold 28px Arial, sans-serif';
    ctx.fillText(String(issuer).toUpperCase(), width / 2, 92);

    ctx.fillStyle = theme.kickerColor;
    ctx.font = 'bold 16px Arial, sans-serif';
    ctx.fillText(`VERIFAI CRYPTOGRAPHIC REGISTRY  •  ${String(category).toUpperCase()}`, width / 2, 128);

    // Main title
    ctx.fillStyle = theme.titleColor;
    ctx.font = theme.titleFont;
    ctx.fillText('CERTIFICATE OF VERIFICATION', width / 2, 240);

    // Divider line
    ctx.strokeStyle = theme.dividerColor;
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(420, 268);
    ctx.lineTo(980, 268);
    ctx.stroke();

    // Subtitle
    ctx.fillStyle = theme.subtitleColor;
    ctx.font = theme.subtitleFont;
    ctx.fillText('This official credential is proudly awarded to', width / 2, 330);

    // Recipient Name
    ctx.fillStyle = theme.recipientColor;
    ctx.font = theme.recipientFont;
    ctx.fillText(recipient_name, width / 2, 420);

    // Underline beneath recipient name
    ctx.strokeStyle = theme.underlineColor;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(260, 444);
    ctx.lineTo(1140, 444);
    ctx.stroke();

    // Event / Course description
    ctx.fillStyle = theme.bodyColor;
    ctx.font = '24px Arial, sans-serif';
    ctx.fillText('for successfully completing / achieving recognition in', width / 2, 505);

    ctx.fillStyle = theme.eventColor;
    ctx.font = 'bold 34px Arial, sans-serif';
    drawWrappedText(ctx, event_or_course, width / 2, 565, 1020, 44);

    // Metadata block (bottom-left)
    ctx.textAlign = 'left';
    ctx.fillStyle = theme.metaLabelColor;
    ctx.font = 'bold 16px Arial, sans-serif';
    ctx.fillText('ISSUE DATE', 110, 725);
    ctx.fillText('ISSUING AUTHORITY', 110, 795);
    ctx.fillText('CERTIFICATE ID', 110, 865);

    ctx.fillStyle = theme.metaValColor;
    ctx.font = '22px Consolas, monospace';
    ctx.fillText(issue_date, 110, 756);
    ctx.fillText(issuer, 110, 826);
    ctx.fillStyle = theme.certIdColor;
    ctx.font = 'bold 22px Consolas, monospace';
    ctx.fillText(cert_id, 110, 896);

    // Official circular cryptographic seal (bottom-center)
    const sealX = 760;
    const sealY = 785;
    ctx.save();
    ctx.beginPath();
    ctx.arc(sealX, sealY, 74, 0, Math.PI * 2);
    ctx.fillStyle = theme.sealFill;
    ctx.fill();
    ctx.lineWidth = 3;
    ctx.strokeStyle = theme.sealOuter;
    ctx.stroke();

    ctx.beginPath();
    ctx.arc(sealX, sealY, 60, 0, Math.PI * 2);
    ctx.lineWidth = 1.5;
    ctx.strokeStyle = theme.sealInner;
    ctx.stroke();

    ctx.textAlign = 'center';
    ctx.fillStyle = theme.sealPrimary;
    ctx.font = 'bold 15px Arial, sans-serif';
    ctx.fillText('VERIFAI', sealX, sealY - 14);
    ctx.fillStyle = theme.sealAccent;
    ctx.font = 'bold 12px Arial, sans-serif';
    ctx.fillText('AUTHENTICATED', sealX, sealY + 8);
    ctx.fillStyle = theme.sealText;
    ctx.font = '11px Consolas, monospace';
    ctx.fillText('ECDSA_SHA_256', sealX, sealY + 28);

    // Crisp KMS security stamp beneath seal
    const stampW = 360;
    const stampH = 30;
    const stampX = sealX - stampW / 2;
    const stampY = 876;
    ctx.fillStyle = theme.stampBg;
    ctx.fillRect(stampX, stampY, stampW, stampH);
    ctx.strokeStyle = theme.stampBorder;
    ctx.lineWidth = 1.5;
    ctx.strokeRect(stampX, stampY, stampW, stampH);
    ctx.fillStyle = theme.stampText;
    ctx.font = 'bold 13px Consolas, monospace';
    ctx.fillText('KMS ECDSA_SHA_256 SIGNED • VERIFAI', sealX, stampY + 20);
    ctx.restore();

    // Generate QR Code encoding verification URL (?cert=<cert_id>) and draw it bottom-right
    const qrBuffer = await generateQrBuffer(verificationUrl, {
        width: 210,
        margin: 2,
        errorCorrectionLevel: 'H',
        color: {
            dark: theme.qrDark,
            light: theme.qrLight
        }
    });
    const qrImage = await loadImage(qrBuffer);

    // Crisp white frame behind QR for reliable scanning on all themes
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(1080, 680, 224, 224);
    ctx.strokeStyle = theme.qrFrameBorder;
    ctx.lineWidth = 2;
    ctx.strokeRect(1080, 680, 224, 224);
    ctx.drawImage(qrImage, 1087, 687, 210, 210);

    ctx.textAlign = 'center';
    ctx.fillStyle = theme.qrLabelColor;
    ctx.font = 'bold 12px Consolas, monospace';
    ctx.fillText('SCAN TO VERIFY CERT', 1192, 922);

    const pngBuffer = canvas.toBuffer('image/png');
    const sha256Hash = computeSha256(pngBuffer);

    return { pngBuffer, sha256Hash, templateTheme: theme.key, verificationUrl };
}

/**
 * Normalizes an uploaded base64 payload (PNG, JPEG, or PDF).
 * For PDFs, converts page 1 to PNG via pdf-to-png-converter before hashing/QR/AI.
 */
async function normalizeUploadedDocument(fileBase64, mimeType) {
    const cleanBase64 = String(fileBase64 || '').replace(/^data:[^;]+;base64,/, '');
    const rawBuffer = Buffer.from(cleanBase64, 'base64');

    const isPdfMime = typeof mimeType === 'string' && mimeType.toLowerCase().includes('pdf');
    const hasPdfHeader = rawBuffer.subarray(0, 5).toString('ascii') === '%PDF-';

    if (isPdfMime || hasPdfHeader) {
        const pngPages = await pdfToPng(rawBuffer, {
            pagesToProcess: [1],
            viewportScale: 2.0,
            returnPageContent: true,
            verbosityLevel: VerbosityLevel.ERRORS
        });

        if (!pngPages || pngPages.length === 0 || !pngPages[0].content) {
            throw new Error('Failed to render page 1 of uploaded PDF document.');
        }

        return {
            imageBuffer: pngPages[0].content,
            effectiveMimeType: 'image/png',
            convertedFromPdf: true
        };
    }

    return {
        imageBuffer: rawBuffer,
        effectiveMimeType: mimeType || 'image/png',
        convertedFromPdf: false
    };
}

/**
 * Produces a token-efficient PNG copy (max 1024px wide) solely for Groq Vision
 * without mutating the original imageBuffer used for SHA-256 hashing and QR decoding.
 */
async function prepareImageForVision(imageBuffer, mimeType, maxWidth = 1024) {
    try {
        const img = await loadImage(imageBuffer);
        if (img.width <= maxWidth) {
            return {
                visionBase64: imageBuffer.toString('base64'),
                visionMimeType: mimeType || 'image/png'
            };
        }
        const scale = maxWidth / img.width;
        const targetWidth = maxWidth;
        const targetHeight = Math.round(img.height * scale);
        const canvas = createCanvas(targetWidth, targetHeight);
        const ctx = canvas.getContext('2d');
        ctx.drawImage(img, 0, 0, targetWidth, targetHeight);
        const resizedPng = canvas.toBuffer('image/png');
        return {
            visionBase64: resizedPng.toString('base64'),
            visionMimeType: 'image/png'
        };
    } catch {
        return {
            visionBase64: imageBuffer.toString('base64'),
            visionMimeType: mimeType || 'image/png'
        };
    }
}

module.exports = {
    CERTIFICATE_THEMES,
    resolveTemplateTheme,
    buildVerificationUrl,
    parseQrPayload,
    generateCertId,
    computeSha256,
    generateCertificatePng,
    normalizeUploadedDocument,
    decodeQrFromImage,
    prepareImageForVision
};
