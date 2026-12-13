const QRCode = require('qrcode');
const jsQR = require('jsqr');
const { PNG } = require('pngjs');
const { createCanvas, loadImage } = require('@napi-rs/canvas');

/**
 * Builds the canonical verification URL embedded inside certificate QR codes.
 */
function buildVerificationUrl(certId) {
    const baseUrl = (process.env.PUBLIC_BASE_URL || `http://localhost:${process.env.PORT || 3000}`).replace(/\/+$/, '');
    return `${baseUrl}/?cert=${encodeURIComponent(String(certId || '').trim())}`;
}

/**
 * Renders a QR code PNG buffer for the given payload string.
 */
async function generateQrBuffer(payload, options = {}) {
    return QRCode.toBuffer(payload, {
        width: options.width || 210,
        margin: options.margin ?? 2,
        errorCorrectionLevel: options.errorCorrectionLevel || 'H',
        color: options.color || {
            dark: '#0f172a',
            light: '#ffffff'
        }
    });
}

/**
 * Parses cert_id and optional HTTP(S) URL from a decoded QR payload string.
 * Supports verification URLs (?cert=...), external http/https URLs, JSON payloads, and raw cert_id strings.
 */
function parseQrPayload(rawText) {
    const trimmed = String(rawText || '').trim();
    if (!trimmed) return { raw: '', certId: null, qrUrl: null, isHttpUrl: false };

    if (/^https?:\/\//i.test(trimmed)) {
        try {
            const parsedUrl = new URL(trimmed);
            const paramCert = parsedUrl.searchParams.get('cert') || parsedUrl.searchParams.get('cert_id');
            if (paramCert && paramCert.trim()) {
                return { raw: trimmed, certId: paramCert.trim(), qrUrl: parsedUrl.href, isHttpUrl: true };
            }
            const pathMatch = parsedUrl.pathname.match(/(VFAI-\d{4}-[A-Za-z0-9]+)/i);
            return {
                raw: trimmed,
                certId: pathMatch ? pathMatch[1].toUpperCase() : null,
                qrUrl: parsedUrl.href,
                isHttpUrl: true
            };
        } catch {
            return { raw: trimmed, certId: null, qrUrl: null, isHttpUrl: false };
        }
    }

    if (trimmed.startsWith('{')) {
        try {
            const obj = JSON.parse(trimmed);
            if (obj && (obj.cert_id || obj.credential_id || obj.url)) {
                const candidateUrl = obj.url && /^https?:\/\//i.test(obj.url) ? String(obj.url).trim() : null;
                const certId = obj.cert_id || obj.credential_id ? String(obj.cert_id || obj.credential_id).trim() : null;
                return {
                    raw: trimmed,
                    certId,
                    qrUrl: candidateUrl,
                    isHttpUrl: Boolean(candidateUrl)
                };
            }
        } catch {
            // Fall through to plain text
        }
    }

    return { raw: trimmed, certId: trimmed, qrUrl: null, isHttpUrl: false };
}

/**
 * Extracts embedded QR code payload from a PNG or JPEG image buffer using jsQR.
 */
async function decodeQrFromImage(imageBuffer, mimeType) {
    let rgbaData = null;
    let width = 0;
    let height = 0;

    const isPng =
        (typeof mimeType === 'string' && mimeType.toLowerCase().includes('png')) ||
        (imageBuffer.length >= 8 && imageBuffer.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])));

    if (isPng) {
        try {
            const parsed = PNG.sync.read(imageBuffer);
            rgbaData = new Uint8ClampedArray(parsed.data);
            width = parsed.width;
            height = parsed.height;
        } catch {
            // Fall through to canvas decoder
        }
    }

    let loadedImg = null;
    if (!rgbaData) {
        loadedImg = await loadImage(imageBuffer);
        width = loadedImg.width;
        height = loadedImg.height;
        const canvas = createCanvas(width, height);
        const ctx = canvas.getContext('2d');
        ctx.drawImage(loadedImg, 0, 0);
        rgbaData = ctx.getImageData(0, 0, width, height).data;
    }

    let decoded = jsQR(rgbaData, width, height, {
        inversionAttempts: 'attemptBoth'
    });

    // Fallback pass on downscaled image for high-res webcam/phone photos of real paper
    if ((!decoded || !decoded.data) && width > 1000) {
        try {
            const img = loadedImg || (await loadImage(imageBuffer));
            const scale = 960 / width;
            const targetW = 960;
            const targetH = Math.round(height * scale);
            const canvas = createCanvas(targetW, targetH);
            const ctx = canvas.getContext('2d');
            ctx.drawImage(img, 0, 0, targetW, targetH);
            const scaledData = ctx.getImageData(0, 0, targetW, targetH).data;
            decoded = jsQR(scaledData, targetW, targetH, { inversionAttempts: 'attemptBoth' });
        } catch {
            // Ignore fallback decode errors
        }
    }

    if (!decoded || !decoded.data) {
        return null;
    }

    return parseQrPayload(decoded.data);
}

module.exports = {
    buildVerificationUrl,
    generateQrBuffer,
    parseQrPayload,
    decodeQrFromImage
};
