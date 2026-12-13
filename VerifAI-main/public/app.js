let currentFileBase64 = null;
let currentMimeType = null;
let currentFileName = null;
let lastVerificationResult = null;
let lastIssuedCertificate = null;
let lastExtractedPayload = null;
let cameraStream = null;

// In-memory Cognito session (zero localStorage usage)
let authSession = {
    idToken: null,
    accessToken: null,
    user: null,
    challengeSession: null,
    challengeUsername: null
};

window.onload = function () {
    const issueDateInput = document.getElementById('issueDate');
    if (issueDateInput) {
        issueDateInput.value = new Date().toISOString().slice(0, 10);
    }
    updateAuthUi();
    refreshMetrics();

    const params = new URLSearchParams(window.location.search);
    const certParam = params.get('cert');
    if (certParam && certParam.trim()) {
        loadPublicCertFromUrl(certParam.trim());
    }
};

function escapeHtml(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function appendSessionLog(message) {
    const timestamp = new Date().toISOString().substring(11, 19);
    const log = document.getElementById('sessionLog');
    if (!log) return;
    log.innerHTML += `<br>&gt; [${timestamp}] ${escapeHtml(message)}`;
    log.scrollTop = log.scrollHeight;
}

function updateAuthUi() {
    const pill = document.getElementById('authStatusPill');
    const openBtn = document.getElementById('authOpenBtn');
    const logoutBtn = document.getElementById('authLogoutBtn');
    const notice = document.getElementById('issuerAuthNotice');

    if (authSession.idToken && authSession.user) {
        const label = authSession.user.email || authSession.user.username || 'ISSUER';
        pill.innerText = `ISSUER: ${label}`;
        pill.className = 'auth-pill auth-signed-in';
        openBtn.classList.add('hidden');
        logoutBtn.classList.remove('hidden');
        if (notice) {
            notice.style.borderColor = 'var(--neon-green)';
            notice.style.color = 'var(--neon-green)';
            notice.style.background = 'rgba(57, 255, 20, 0.05)';
            notice.innerText = `[ COGNITO ISSUER SESSION ACTIVE: ${label} ]`;
        }
    } else {
        pill.innerText = 'GUEST VERIFIER';
        pill.className = 'auth-pill auth-guest';
        openBtn.classList.remove('hidden');
        logoutBtn.classList.add('hidden');
        if (notice) {
            notice.style.borderColor = 'var(--neon-yellow)';
            notice.style.color = 'var(--neon-yellow)';
            notice.style.background = 'rgba(252, 238, 10, 0.05)';
            notice.innerText = '[ COGNITO ISSUER AUTH REQUIRED FOR MINTING & BULK ISSUANCE — CLICK "ISSUER SIGN IN" IN HEADER ]';
        }
    }
}

function getIssuerAuthHeaders() {
    if (!authSession.idToken) {
        openAuthModal('Please sign in with Amazon Cognito to perform issuer operations.');
        return null;
    }
    return {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${authSession.idToken}`
    };
}

function openAuthModal(message = '') {
    document.getElementById('authModal').classList.remove('hidden');
    document.getElementById('authModalMessage').innerText = message;
    switchAuthTab('login');
}

function closeAuthModal() {
    document.getElementById('authModal').classList.add('hidden');
    document.getElementById('authModalMessage').innerText = '';
}

function switchAuthTab(tab) {
    ['loginForm', 'signupForm', 'confirmForm', 'challengeForm'].forEach((id) => {
        document.getElementById(id).classList.add('hidden');
    });
    ['tabBtnLogin', 'tabBtnSignup', 'tabBtnConfirm'].forEach((id) => {
        document.getElementById(id).classList.remove('active');
    });

    if (tab === 'login') {
        document.getElementById('loginForm').classList.remove('hidden');
        document.getElementById('tabBtnLogin').classList.add('active');
    } else if (tab === 'signup') {
        document.getElementById('signupForm').classList.remove('hidden');
        document.getElementById('tabBtnSignup').classList.add('active');
    } else if (tab === 'confirm') {
        document.getElementById('confirmForm').classList.remove('hidden');
        document.getElementById('tabBtnConfirm').classList.add('active');
    } else if (tab === 'challenge') {
        document.getElementById('challengeForm').classList.remove('hidden');
    }
}

async function submitCognitoLogin(event) {
    event.preventDefault();
    const msg = document.getElementById('authModalMessage');
    const username = document.getElementById('loginUsername').value.trim();
    const password = document.getElementById('loginPassword').value;
    msg.innerText = 'Authenticating with Amazon Cognito...';

    try {
        const res = await fetch('/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password })
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Authentication failed');

        if (data.challengeName === 'NEW_PASSWORD_REQUIRED') {
            authSession.challengeSession = data.session;
            authSession.challengeUsername = username;
            switchAuthTab('challenge');
            msg.innerText = 'Set a permanent password to complete sign-in.';
            return;
        }

        authSession.idToken = data.idToken;
        authSession.accessToken = data.accessToken;
        authSession.user = data.user;
        updateAuthUi();
        closeAuthModal();
        appendSessionLog(`Cognito issuer signed in: ${data.user?.email || data.user?.username}`);
    } catch (err) {
        msg.innerText = `Login error: ${err.message}`;
    }
}

async function submitNewPasswordChallenge(event) {
    event.preventDefault();
    const msg = document.getElementById('authModalMessage');
    const newPassword = document.getElementById('challengeNewPassword').value;
    msg.innerText = 'Updating Cognito password...';

    try {
        const res = await fetch('/api/auth/respond-challenge', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                username: authSession.challengeUsername,
                newPassword,
                session: authSession.challengeSession
            })
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Challenge response failed');

        authSession.idToken = data.idToken;
        authSession.accessToken = data.accessToken;
        authSession.user = data.user;
        authSession.challengeSession = null;
        updateAuthUi();
        closeAuthModal();
        appendSessionLog(`Cognito issuer signed in: ${data.user?.email || data.user?.username}`);
    } catch (err) {
        msg.innerText = `Password update error: ${err.message}`;
    }
}

async function submitCognitoSignup(event) {
    event.preventDefault();
    const msg = document.getElementById('authModalMessage');
    const name = document.getElementById('signupName').value.trim();
    const email = document.getElementById('signupEmail').value.trim();
    const password = document.getElementById('signupPassword').value;
    msg.innerText = 'Registering issuer in Amazon Cognito...';

    try {
        const res = await fetch('/api/auth/signup', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: email, email, password, name })
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Sign-up failed');

        if (data.userConfirmed) {
            switchAuthTab('login');
            document.getElementById('loginUsername').value = email;
            msg.innerText = 'Account created and confirmed! Please sign in.';
        } else {
            switchAuthTab('confirm');
            document.getElementById('confirmUsername').value = email;
            msg.innerText = 'Check your email for the Cognito confirmation code.';
        }
    } catch (err) {
        msg.innerText = `Sign-up error: ${err.message}`;
    }
}

async function submitCognitoConfirm(event) {
    event.preventDefault();
    const msg = document.getElementById('authModalMessage');
    const username = document.getElementById('confirmUsername').value.trim();
    const code = document.getElementById('confirmCode').value.trim();
    msg.innerText = 'Confirming Cognito account...';

    try {
        const res = await fetch('/api/auth/confirm', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, code })
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Confirmation failed');

        switchAuthTab('login');
        document.getElementById('loginUsername').value = username;
        msg.innerText = 'Account confirmed! Sign in with your password.';
    } catch (err) {
        msg.innerText = `Confirmation error: ${err.message}`;
    }
}

function logoutIssuer() {
    authSession = {
        idToken: null,
        accessToken: null,
        user: null,
        challengeSession: null,
        challengeUsername: null
    };
    updateAuthUi();
    appendSessionLog('Issuer signed out of Cognito session.');
}

function switchView(viewId, element) {
    if (viewId !== 'view-verify') {
        stopCameraScanner();
    }
    document.querySelectorAll('.nav-item').forEach((el) => el.classList.remove('active'));
    if (element) element.classList.add('active');

    ['view-verify', 'view-issue', 'view-registry', 'view-archives', 'view-logs'].forEach((id) => {
        document.getElementById(id).classList.add('hidden');
    });
    document.getElementById(viewId).classList.remove('hidden');

    if (viewId === 'view-verify') {
        refreshMetrics();
    } else if (viewId === 'view-registry') {
        loadRegistry();
    } else if (viewId === 'view-archives') {
        loadAuditArchives();
    } else if (viewId === 'view-logs') {
        fetchServerLogs();
    }
}

async function refreshMetrics() {
    try {
        const res = await fetch('/api/certificates');
        const data = await res.json();
        if (data.success && data.metrics) {
            document.getElementById('metricIssued').innerText = data.metrics.total_issued ?? 0;
            document.getElementById('metricAuthentic').innerText = data.metrics.authentic_count ?? 0;
            document.getElementById('metricFlagged').innerText = data.metrics.flagged_certs ?? 0;
            document.getElementById('metricAudits').innerText = data.metrics.total_verifications ?? 0;
        }
    } catch (err) {
        appendSessionLog(`Metric sync failed: ${err.message}`);
    }
}

function handleFileSelect(event) {
    const file = event.target.files[0];
    if (!file) return;

    currentMimeType = file.type || (file.name.toLowerCase().endsWith('.pdf') ? 'application/pdf' : 'image/png');
    currentFileName = file.name;

    const reader = new FileReader();
    reader.onload = function (e) {
        const dataUrl = e.target.result;
        currentFileBase64 = dataUrl.split(',')[1];

        document.getElementById('dropText').style.display = 'none';
        document.getElementById('fileBtn').style.display = 'none';

        const imgWrapper = document.getElementById('imageWrapper');
        const imgPreview = document.getElementById('imagePreview');
        const pdfBadge = document.getElementById('pdfSelectedBadge');

        if (currentMimeType.toLowerCase().includes('pdf') || file.name.toLowerCase().endsWith('.pdf')) {
            imgWrapper.style.display = 'none';
            imgPreview.src = '';
            pdfBadge.classList.remove('hidden');
            pdfBadge.innerText = `PDF QUEUED: ${file.name} (${(file.size / 1024).toFixed(1)} KB) — Page 1 will convert to PNG on backend`;
        } else {
            pdfBadge.classList.add('hidden');
            imgWrapper.style.display = 'inline-block';
            imgPreview.src = dataUrl;
        }

        appendSessionLog(`Loaded file "${file.name}" (${(file.size / 1024).toFixed(2)} KB, ${currentMimeType}).`);
    };
    reader.readAsDataURL(file);
}

async function startCameraScanner() {
    const statusEl = document.getElementById('cameraStatusMsg');
    const previewBox = document.getElementById('cameraPreviewBox');
    const video = document.getElementById('cameraVideo');

    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        statusEl.innerText = 'Camera API unavailable in this browser context. Use HTTPS/localhost or upload a photo.';
        statusEl.style.color = 'var(--neon-red)';
        return;
    }

    stopCameraScanner();
    statusEl.innerText = 'Requesting camera permission for live paper scan...';
    statusEl.style.color = 'var(--neon-cyan)';

    try {
        try {
            cameraStream = await navigator.mediaDevices.getUserMedia({
                video: { facingMode: { ideal: 'environment' }, width: { ideal: 1920 }, height: { ideal: 1080 } },
                audio: false
            });
        } catch {
            cameraStream = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
        }

        video.srcObject = cameraStream;
        await video.play();
        previewBox.classList.remove('hidden');
        statusEl.innerText = 'Camera live. Hold printed certificate steady with QR code visible, then click CAPTURE & VERIFY.';
        statusEl.style.color = 'var(--neon-green)';
        appendSessionLog('Live webcam scanner activated for Real Paper verification.');
    } catch (err) {
        statusEl.innerText = `Camera access denied or unavailable: ${err.message}`;
        statusEl.style.color = 'var(--neon-red)';
        appendSessionLog(`Camera scanner error: ${err.message}`);
    }
}

function stopCameraScanner() {
    const video = document.getElementById('cameraVideo');
    const previewBox = document.getElementById('cameraPreviewBox');
    const statusEl = document.getElementById('cameraStatusMsg');

    if (cameraStream) {
        cameraStream.getTracks().forEach((track) => track.stop());
        cameraStream = null;
    }
    if (video) {
        video.srcObject = null;
    }
    if (previewBox) {
        previewBox.classList.add('hidden');
    }
    if (statusEl) {
        statusEl.innerText = 'Use webcam or phone camera to photograph a printed certificate for physical-rescan verification.';
        statusEl.style.color = 'var(--text-muted)';
    }
}

async function captureAndVerifyFrame() {
    const video = document.getElementById('cameraVideo');
    if (!video || !cameraStream || video.videoWidth === 0) {
        alert('Camera stream is not ready yet.');
        return;
    }

    const canvas = document.createElement('canvas');
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    const ctx = canvas.getContext('2d');
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);

    const dataUrl = canvas.toDataURL('image/png');
    currentFileBase64 = dataUrl.split(',')[1];
    currentMimeType = 'image/png';
    currentFileName = `real-paper-scan-${Date.now()}.png`;

    document.getElementById('dropText').style.display = 'none';
    document.getElementById('fileBtn').style.display = 'none';
    document.getElementById('pdfSelectedBadge').classList.add('hidden');
    document.getElementById('imageWrapper').style.display = 'inline-block';
    document.getElementById('imagePreview').src = dataUrl;

    stopCameraScanner();
    appendSessionLog(`Captured webcam frame (${canvas.width}x${canvas.height}). Sending to Track 4 verification pipeline...`);
    await runVerification();
}

async function loadPublicCertFromUrl(certId) {
    const banner = document.getElementById('urlLookupBanner');
    appendSessionLog(`URL query ?cert=${certId} detected. Querying public DynamoDB registry...`);

    try {
        const res = await fetch(`/api/certificates/${encodeURIComponent(certId)}`);
        const data = await res.json();

        if (res.status === 404 || !data.found) {
            if (banner) {
                banner.classList.remove('hidden');
                banner.style.borderColor = 'var(--neon-yellow)';
                banner.style.color = 'var(--neon-yellow)';
                banner.innerText = `[ QR URL AUTO-LOOKUP: "${certId}" WAS NOT FOUND IN DYNAMODB REGISTRY ]`;
            }
            renderTrustReport({
                verdict: 'UNVERIFIED',
                verification_mode: 'PUBLIC_URL_NOT_FOUND',
                verdictReasons: [`Certificate ID "${certId}" from URL query parameter was not found in VerifAI_Certificates.`],
                layer1: {
                    inRegistry: false,
                    hashMatch: null,
                    kmsStatus: 'NOT_IN_REGISTRY',
                    qrCertId: certId,
                    qrUrl: window.location.href
                },
                layer2: {
                    model: 'DynamoDB Registry Lookup',
                    latencyMs: 0,
                    visualStatus: 'PASS',
                    visualIntegrityScore: 0,
                    visualNotes: 'No certificate image uploaded yet; upload or scan the paper certificate to run Layer 2 AI visual forensics.',
                    extracted: { credential_id: certId }
                }
            }, true);
            return;
        }

        if (!res.ok || !data.success) {
            throw new Error(data.error || 'Failed to look up certificate');
        }

        const cert = data.certificate;
        const isRevokedOrFlagged = ['REVOKED', 'FLAGGED'].includes(cert.status);
        const metaCheck = data.metadataKmsCheck;
        const kmsStatus = isRevokedOrFlagged
            ? 'REVOKED'
            : metaCheck
            ? metaCheck.verified
                ? 'VERIFIED'
                : 'INVALID'
            : cert.kms_signature
            ? 'VERIFIED'
            : 'NOT_SIGNED';

        const verdict = isRevokedOrFlagged || kmsStatus === 'INVALID' ? 'TAMPERED' : 'AUTHENTIC';
        const mode = cert.status === 'REVOKED'
            ? 'REGISTRY_REVOKED'
            : cert.status === 'FLAGGED'
            ? 'REGISTRY_FLAGGED'
            : 'PUBLIC_REGISTRY_URL_LOOKUP';

        if (banner) {
            banner.classList.remove('hidden');
            banner.style.borderColor = verdict === 'AUTHENTIC' ? 'var(--neon-green)' : 'var(--neon-red)';
            banner.style.color = verdict === 'AUTHENTIC' ? 'var(--neon-green)' : 'var(--neon-red)';
            banner.innerText = `[ PUBLIC VERIFICATION URL LOADED: ${cert.cert_id} • STATUS=${cert.status} • KMS=${kmsStatus} ]`;
        }

        const publicReportPayload = {
            verdict,
            verification_mode: mode,
            verdictReasons: [
                isRevokedOrFlagged
                    ? `DynamoDB registry status for ${cert.cert_id} is ${cert.status}${cert.status_reason ? ` (${cert.status_reason})` : ''}.`
                    : `Public registry record ${cert.cert_id} is ACTIVE in DynamoDB with AWS KMS ECDSA_SHA_256 signature (${kmsStatus}).`
            ],
            layer1: {
                inRegistry: true,
                hashMatch: null,
                kmsStatus,
                kmsCheckType: cert.metadata_signature ? 'METADATA_CANONICAL_JSON' : 'ARTIFACT_SHA256',
                uploadedSha256: cert.sha256_hash,
                registrySha256: cert.sha256_hash,
                s3Key: cert.s3_key,
                qrCertId: cert.cert_id,
                qrUrl: window.location.href,
                registryCert: cert,
                presignedUrl: data.presignedUrl || null
            },
            layer2: {
                model: 'DynamoDB + KMS Public Registry',
                latencyMs: 0,
                visualStatus: 'PASS',
                visualIntegrityScore: verdict === 'AUTHENTIC' ? 100 : 0,
                visualNotes: 'Loaded directly from DynamoDB public registry via ?cert= URL. Upload or scan the physical certificate to perform Layer 2 AI visual inspection.',
                extracted: {
                    recipient_name: cert.recipient_name,
                    issuer: cert.issuer,
                    event_or_course: cert.event_or_course,
                    issue_date: cert.issue_date,
                    credential_id: cert.cert_id,
                    category: cert.category || 'OFFICIAL CREDENTIAL'
                }
            }
        };
        lastVerificationResult = publicReportPayload;
        renderTrustReport(publicReportPayload, true);
    } catch (err) {
        appendSessionLog(`Public ?cert= lookup failed: ${err.message}`);
    }
}

async function runVerification() {
    if (!currentFileBase64) {
        alert('Please select a PNG, JPG, or PDF certificate first.');
        return;
    }

    const verifyBtn = document.getElementById('verifyBtn');
    const resultSection = document.getElementById('resultSection');
    const scanLine = document.getElementById('scanLine');
    const telemetryOut = document.getElementById('aiTelemetryOutput');

    verifyBtn.disabled = true;
    verifyBtn.innerText = '[ VERIFYING DYNAMODB + KMS + QWEN VISION... ]';
    scanLine.style.display = 'block';
    resultSection.classList.add('hidden');
    telemetryOut.textContent = '> Routing payload to VerifAI AWS + Groq verification gateway...\n';
    appendSessionLog(`Starting two-layer verification for ${currentFileName}...`);

    try {
        const response = await fetch('/api/verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                fileBase64: currentFileBase64,
                mimeType: currentMimeType,
                fileName: currentFileName
            })
        });

        const data = await response.json();
        scanLine.style.display = 'none';

        if (!response.ok || !data.success) {
            throw new Error(data.error || 'Verification gateway returned an error.');
        }

        lastVerificationResult = data;

        if (data.previewPngBase64) {
            document.getElementById('pdfSelectedBadge').classList.add('hidden');
            document.getElementById('imageWrapper').style.display = 'inline-block';
            document.getElementById('imagePreview').src = `data:image/png;base64,${data.previewPngBase64}`;
        }

        renderTrustReport(data, false);
        refreshMetrics();
        appendSessionLog(`Verification complete: Verdict=${data.verdict}, Mode=${data.verification_mode}, KMS=${data.layer1?.kmsStatus} (Audit ${data.auditRecord?.audit_id || 'N/A'}).`);
    } catch (err) {
        scanLine.style.display = 'none';
        appendSessionLog(`ERROR: ${err.message}`);
        alert(`Verification failed: ${err.message}`);
    } finally {
        verifyBtn.disabled = false;
        verifyBtn.innerText = '[ RUN TWO-LAYER CERTIFICATE VERIFICATION ]';
    }
}

function kvRow(label, valueHtml) {
    return `<div class="kv-row"><span class="kv-key">${escapeHtml(label)}</span><span class="kv-val">${valueHtml}</span></div>`;
}

function extTableRow(label, valueHtml) {
    return `<tr><td class="ext-key">${escapeHtml(label)}</td><td class="ext-val">${valueHtml}</td></tr>`;
}

function renderTrustReport(data, fromUrlLookup = false) {
    const resultSection = document.getElementById('resultSection');
    const urlBanner = document.getElementById('urlLookupBanner');
    if (urlBanner && !fromUrlLookup) {
        urlBanner.classList.add('hidden');
    }

    const card = document.getElementById('trustReportCard');
    const badge = document.getElementById('verdictBadge');
    const modeBadge = document.getElementById('verificationModeBadge');
    const title = document.getElementById('trustVerdictTitle');
    const summary = document.getElementById('trustVerdictSummary');

    const verdict = data.verdict || 'UNVERIFIED';
    const mode = data.verification_mode || 'STANDARD';
    card.classList.remove('state-authentic', 'state-tampered', 'state-unverified');
    badge.classList.remove('verdict-authentic', 'verdict-tampered', 'verdict-unverified');

    if (verdict === 'AUTHENTIC') {
        card.classList.add('state-authentic');
        badge.classList.add('verdict-authentic');
        title.innerText =
            mode === 'VERIFIED_PHYSICAL_RESCAN'
                ? 'VERIFIED REAL PAPER (PHYSICAL RESCAN)'
                : 'VERIFIED GENUINE CERTIFICATE';
    } else if (verdict === 'TAMPERED') {
        card.classList.add('state-tampered');
        badge.classList.add('verdict-tampered');
        title.innerText =
            mode === 'CONTENT_MISMATCH'
                ? 'CONTENT MISMATCH — TAMPERING DETECTED'
                : 'TAMPERING, KMS FAILURE OR REVOCATION DETECTED';
    } else {
        card.classList.add('state-unverified');
        badge.classList.add('verdict-unverified');
        title.innerText = 'UNREGISTERED / UNVERIFIED ORIGIN';
    }

    badge.innerText = verdict;
    if (modeBadge) {
        modeBadge.innerText = `MODE: ${mode}`;
    }
    summary.innerText = (data.verdictReasons || []).join(' ');

    const l1 = data.layer1 || {};
    const l2 = data.layer2 || {};
    const ext = l2.extracted || {};

    let hashMatchHtml = '<span style="color: var(--neon-yellow);">NOT IN REGISTRY</span>';
    if (l1.hashMatch === true) {
        hashMatchHtml = '<span style="color: var(--neon-green); font-weight: bold;">EXACT MATCH</span>';
    } else if (l1.hashMatch === false && mode === 'VERIFIED_PHYSICAL_RESCAN') {
        hashMatchHtml = '<span style="color: var(--neon-cyan); font-weight: bold;">DIFFERENT (PHYSICAL RESCAN)</span>';
    } else if (l1.hashMatch === false) {
        hashMatchHtml = '<span style="color: var(--neon-red); font-weight: bold;">MISMATCH</span>';
    } else if (fromUrlLookup && l1.inRegistry) {
        hashMatchHtml = '<span style="color: var(--text-muted);">REGISTRY LOOKUP ONLY</span>';
    }

    let kmsHtml = '<span style="color: var(--text-muted);">NOT IN REGISTRY</span>';
    const kmsMethodSuffix = l1.kmsCheckType === 'METADATA_CANONICAL_JSON'
        ? ' (METADATA)'
        : l1.kmsCheckType === 'ARTIFACT_SHA256'
        ? ' (ARTIFACT)'
        : '';
    if (l1.kmsStatus === 'VERIFIED') {
        kmsHtml = `<span style="color: var(--neon-green); font-weight: bold;">VERIFIED${escapeHtml(kmsMethodSuffix)}</span>`;
    } else if (l1.kmsStatus === 'INVALID') {
        kmsHtml = `<span style="color: var(--neon-red); font-weight: bold;">INVALID${escapeHtml(kmsMethodSuffix)}</span>`;
    } else if (l1.kmsStatus === 'REVOKED') {
        kmsHtml = '<span style="color: var(--neon-red); font-weight: bold;">REVOKED / FLAGGED</span>';
    } else if (l1.kmsStatus === 'NOT_SIGNED') {
        kmsHtml = '<span style="color: var(--neon-yellow);">NOT KMS SIGNED</span>';
    }

    const registryStatusHtml = l1.registryCert
        ? `<span style="color: ${l1.registryCert.status === 'ACTIVE' ? 'var(--neon-green)' : 'var(--neon-red)'}; font-weight: bold;">${escapeHtml(l1.registryCert.status)}</span>`
        : '<span style="color: var(--text-muted);">N/A</span>';

    document.getElementById('layer1Details').innerHTML = [
        kvRow('DynamoDB Registry', l1.inRegistry ? '<span style="color: var(--neon-green);">FOUND</span>' : '<span style="color: var(--neon-yellow);">NOT FOUND</span>'),
        kvRow('Verification Mode', `<strong style="color: var(--neon-cyan);">${escapeHtml(mode)}</strong>`),
        kvRow('AWS KMS (ECDSA)', kmsHtml),
        kvRow('SHA-256 Status', hashMatchHtml),
        kvRow('Registry Status', registryStatusHtml),
        kvRow('S3 Artifact Key', escapeHtml(l1.s3Key || '—')),
        kvRow('Uploaded SHA-256', l1.uploadedSha256 ? `<span title="${escapeHtml(l1.uploadedSha256)}">${escapeHtml(l1.uploadedSha256.slice(0, 24))}...</span>` : '—')
    ].join('');

    // Clickable link if QR contains an external/http(s) URL
    const qrLinkRow = document.getElementById('qrLinkRow');
    const qrLinkAnchor = document.getElementById('qrExternalLink');
    if (qrLinkRow && qrLinkAnchor) {
        if (l1.qrUrl && /^https?:\/\//i.test(l1.qrUrl)) {
            qrLinkAnchor.href = l1.qrUrl;
            qrLinkAnchor.textContent = l1.qrUrl;
            qrLinkRow.classList.remove('hidden');
        } else {
            qrLinkAnchor.href = '#';
            qrLinkAnchor.textContent = '';
            qrLinkRow.classList.add('hidden');
        }
    }

    // Visual Integrity Score bar (0-100)
    const rawScore = l2.visualIntegrityScore ?? ext.visual_integrity_score ?? l2.confidenceLevel ?? 0;
    const score = Math.max(0, Math.min(100, Math.round(Number(rawScore) || 0)));
    const scoreValueEl = document.getElementById('visualScoreValue');
    const scoreFillEl = document.getElementById('visualScoreFill');
    const scoreColor = score >= 75 ? 'var(--neon-green)' : score >= 45 ? 'var(--neon-yellow)' : 'var(--neon-red)';
    if (scoreValueEl && scoreFillEl) {
        scoreValueEl.innerText = `${score} / 100`;
        scoreValueEl.style.color = scoreColor;
        scoreFillEl.style.width = `${score}%`;
        scoreFillEl.style.backgroundColor = scoreColor;
    }

    document.getElementById('forensicNotesText').innerText =
        l2.visualNotes || l2.forensicNotes || ext.visual_notes || 'No additional forensic notes.';

    const tamperingList = document.getElementById('tamperingList');
    if (Array.isArray(l2.tamperingIndicators) && l2.tamperingIndicators.length > 0) {
        tamperingList.classList.remove('hidden');
        tamperingList.innerHTML = l2.tamperingIndicators.map((item) => `<li>${escapeHtml(item)}</li>`).join('');
    } else {
        tamperingList.classList.add('hidden');
        tamperingList.innerHTML = '';
    }

    const fieldCompBox = document.getElementById('fieldComparisonBox');
    if (fieldCompBox) {
        if (Array.isArray(l1.fieldComparisons) && l1.fieldComparisons.length > 0) {
            fieldCompBox.classList.remove('hidden');
            fieldCompBox.innerHTML =
                `<div style="color: var(--neon-cyan); font-weight: 700; margin-bottom: 6px; text-transform: uppercase;">Signed Metadata Comparison (Physical Rescan)</div>` +
                l1.fieldComparisons
                    .map((c) => {
                        const badgeText = c.matched
                            ? '<span style="color: var(--neon-green); font-weight: 700;">MATCH</span>'
                            : '<span style="color: var(--neon-red); font-weight: 700;">MISMATCH</span>';
                        return `<div class="field-comp-row"><span>${escapeHtml(c.label)}: ${escapeHtml(c.extracted || '—')} (expected: ${escapeHtml(c.expected || '—')})</span>${badgeText}</div>`;
                    })
                    .join('');
        } else {
            fieldCompBox.classList.add('hidden');
            fieldCompBox.innerHTML = '';
        }
    }

    // Card 2: Extracted Certificate Data
    const credentialId = ext.credential_id || ext.cert_id || l1.qrCertId || '—';
    const category = ext.category || ext.document_type || 'Unknown';
    const visualStatusHtml =
        l2.visualStatus === 'PASS'
            ? '<span style="color: var(--neon-green); font-weight: bold;">PASS</span>'
            : '<span style="color: var(--neon-red); font-weight: bold;">ANOMALY</span>';

    document.getElementById('layer2Details').innerHTML = [
        extTableRow('Recipient Name', escapeHtml(ext.recipient_name || '—')),
        extTableRow('Issuer', escapeHtml(ext.issuer || '—')),
        extTableRow('Event / Course', escapeHtml(ext.event_or_course || '—')),
        extTableRow('Issue Date', escapeHtml(ext.issue_date || '—')),
        extTableRow('Credential ID', `<span style="color: var(--neon-cyan);">${escapeHtml(credentialId)}</span>`),
        extTableRow('Category', escapeHtml(category)),
        extTableRow('QR Decoded ID', escapeHtml(l1.qrCertId || 'None detected')),
        extTableRow('Visual Forensics', `${visualStatusHtml} (${score}/100)`),
        extTableRow('PDF Normalized', l1.convertedFromPdf ? 'Yes (Page 1 -> PNG)' : 'No (Direct Image)')
    ].join('');

    lastExtractedPayload = {
        verdict,
        verification_mode: mode,
        recipient_name: ext.recipient_name || null,
        issuer: ext.issuer || null,
        event_or_course: ext.event_or_course || null,
        issue_date: ext.issue_date || null,
        credential_id: ext.credential_id || ext.cert_id || null,
        category: ext.category || ext.document_type || null,
        visual_integrity_score: score,
        visual_notes: l2.visualNotes || l2.forensicNotes || null,
        qr_cert_id: l1.qrCertId || null,
        qr_url: l1.qrUrl || null
    };

    const publicActionBox = document.getElementById('publicCertActionBox');
    const publicS3Link = document.getElementById('publicCertS3Link');
    if (publicActionBox && publicS3Link) {
        if (l1.presignedUrl) {
            publicS3Link.href = l1.presignedUrl;
            publicActionBox.classList.remove('hidden');
        } else {
            publicActionBox.classList.add('hidden');
        }
    }

    const btnFlag = document.getElementById('btnFlagCert');
    const btnRevoke = document.getElementById('btnRevokeCert');
    if (l1.registryCert) {
        btnFlag.classList.remove('hidden');
        btnRevoke.classList.remove('hidden');
    } else {
        btnFlag.classList.add('hidden');
        btnRevoke.classList.add('hidden');
    }

    document.getElementById('telemetryMeta').innerText = `${l2.model || 'qwen/qwen3.8-27b'} • ${l2.latencyMs ?? 0}ms`;
    document.getElementById('aiTelemetryOutput').textContent =
        `[GROQ_LPU_MODEL]: ${l2.model}\n` +
        `[INFERENCE_LATENCY]: ${l2.latencyMs} ms\n` +
        `[VERIFICATION_MODE]: ${mode}\n` +
        `[VISUAL_INTEGRITY_SCORE]: ${score}/100\n` +
        `[UPLOADED_SHA256]: ${l1.uploadedSha256 || 'N/A'}\n` +
        `[KMS_SIGNATURE_STATUS]: ${l1.kmsStatus}\n` +
        `[QR_CERT_ID]: ${l1.qrCertId || 'NONE'}\n` +
        `[QR_URL]: ${l1.qrUrl || 'NONE'}\n` +
        `[AUDIT_RECORD_ID]: ${data.auditRecord?.audit_id ?? 'N/A'}\n\n` +
        `--- RAW MODEL RESPONSE ---\n${l2.rawText || ''}`;

    resultSection.classList.remove('hidden');
}

async function copyExtractedJson() {
    if (!lastExtractedPayload) return;
    const btn = document.getElementById('copyExtractedJsonBtn');
    const jsonText = JSON.stringify(lastExtractedPayload, null, 2);

    try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(jsonText);
        } else {
            const ta = document.createElement('textarea');
            ta.value = jsonText;
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            document.body.removeChild(ta);
        }
        if (btn) {
            const original = btn.innerText;
            btn.innerText = '[ COPIED JSON! ]';
            setTimeout(() => {
                btn.innerText = original;
            }, 1800);
        }
        appendSessionLog('Copied extracted certificate JSON to clipboard.');
    } catch (err) {
        alert(`Could not copy JSON: ${err.message}`);
    }
}

async function updateActiveCertStatus(newStatus) {
    const certId = lastVerificationResult?.layer1?.registryCert?.cert_id;
    if (!certId) return;

    const headers = getIssuerAuthHeaders();
    if (!headers) return;

    const reason = prompt(`Enter reason for marking ${certId} as ${newStatus}:`);
    if (reason === null) return;

    try {
        const res = await fetch(`/api/certificates/${encodeURIComponent(certId)}/status`, {
            method: 'PATCH',
            headers,
            body: JSON.stringify({
                status: newStatus,
                reason: reason.trim() || `Marked ${newStatus} from Verification Trust Report`
            })
        });
        const data = await res.json();
        if (res.status === 401) {
            logoutIssuer();
            openAuthModal(data.error || 'Cognito session expired. Please sign in again.');
            return;
        }
        if (!res.ok || !data.success) throw new Error(data.error || 'Status update failed');

        appendSessionLog(`Immutable DynamoDB status update: ${certId} -> ${newStatus}.`);
        lastVerificationResult.layer1.registryCert = data.certificate;
        if (newStatus === 'FLAGGED' || newStatus === 'REVOKED') {
            lastVerificationResult.verdict = 'TAMPERED';
            lastVerificationResult.verdictReasons = [`DynamoDB registry status for ${certId} updated to ${newStatus} (${data.certificate.status_reason}).`];
        }
        renderTrustReport(lastVerificationResult);
        refreshMetrics();
    } catch (err) {
        alert(`Status update failed: ${err.message}`);
    }
}

async function logHumanReview() {
    if (!lastVerificationResult) return;
    const certId = lastVerificationResult.layer1?.registryCert?.cert_id || lastVerificationResult.layer1?.qrCertId || null;
    const notes = prompt('Enter human reviewer audit note (appended immutably to DynamoDB):');
    if (!notes) return;

    try {
        const res = await fetch('/api/audits/review', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                cert_id: certId,
                verdict: 'HUMAN_REVIEW',
                notes,
                actor: authSession.user?.email || 'HUMAN_REVIEWER'
            })
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Failed to log human review');
        appendSessionLog(`Human review note logged (${data.auditRecord.audit_id}).`);
        alert('Human review note recorded in immutable DynamoDB audit vault.');
    } catch (err) {
        alert(`Failed to save review note: ${err.message}`);
    }
}

function downloadTrustReport() {
    if (!lastVerificationResult) return;
    const r = lastVerificationResult;
    const reportText = [
        'VERIFAI AWS + GROQ VERIFICATION TRUST REPORT',
        '============================================',
        `Timestamp: ${new Date().toISOString()}`,
        `Verdict: ${r.verdict}`,
        `Verification Mode: ${r.verification_mode || 'STANDARD'}`,
        `Summary: ${(r.verdictReasons || []).join(' ')}`,
        '',
        'LAYER 1: CRYPTOGRAPHIC, KMS & DYNAMODB',
        `In Registry: ${r.layer1?.inRegistry}`,
        `Hash Match: ${r.layer1?.hashMatch}`,
        `KMS Signature Status: ${r.layer1?.kmsStatus} (${r.layer1?.kmsCheckType || 'NONE'})`,
        `S3 Artifact Key: ${r.layer1?.s3Key || 'N/A'}`,
        `Uploaded SHA-256: ${r.layer1?.uploadedSha256 || 'N/A'}`,
        `Registry SHA-256: ${r.layer1?.registrySha256 || 'N/A'}`,
        `QR Certificate ID: ${r.layer1?.qrCertId || 'None'}`,
        `QR URL: ${r.layer1?.qrUrl || 'None'}`,
        `Registry Status: ${r.layer1?.registryCert?.status || 'N/A'}`,
        '',
        'LAYER 2: AI VISUAL FORENSICS',
        `Model: ${r.layer2?.model}`,
        `Visual Integrity Score: ${r.layer2?.visualIntegrityScore ?? r.layer2?.confidenceLevel ?? 'N/A'}/100`,
        `Visual Status: ${r.layer2?.visualStatus}`,
        `Extracted Metadata: ${JSON.stringify(r.layer2?.extracted || {}, null, 2)}`,
        `Visual Notes: ${r.layer2?.visualNotes || r.layer2?.forensicNotes || ''}`
    ].join('\n');

    const blob = new Blob([reportText], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `VerifAI_Trust_Report_${r.layer1?.registryCert?.cert_id || Date.now()}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// SINGLE CERTIFICATE ISSUANCE (COGNITO PROTECTED)
async function submitIssueForm(event) {
    event.preventDefault();
    const headers = getIssuerAuthHeaders();
    if (!headers) return;

    const btn = document.getElementById('issueSubmitBtn');
    btn.disabled = true;
    btn.innerText = '[ SIGNING KMS + UPLOADING S3 + WRITING DYNAMODB... ]';

    const payload = {
        recipient_name: document.getElementById('issueRecipient').value.trim(),
        email: document.getElementById('issueEmail').value.trim() || null,
        issuer: document.getElementById('issueIssuer').value.trim(),
        event_or_course: document.getElementById('issueEvent').value.trim(),
        issue_date: document.getElementById('issueDate').value,
        category: document.getElementById('issueCategory').value,
        template_theme: document.getElementById('issueTemplateTheme').value
    };

    try {
        const res = await fetch('/api/certificates/issue', {
            method: 'POST',
            headers,
            body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (res.status === 401) {
            logoutIssuer();
            openAuthModal(data.error || 'Cognito session expired. Please sign in again.');
            return;
        }
        if (!res.ok || !data.success) throw new Error(data.error || 'Certificate issuance failed');

        lastIssuedCertificate = data;
        document.getElementById('issuedEmptyState').classList.add('hidden');
        document.getElementById('issuedResultBox').classList.remove('hidden');

        const c = data.certificate;
        document.getElementById('issuedMetadataList').innerHTML = [
            kvRow('Certificate ID', `<strong style="color: var(--neon-cyan);">${escapeHtml(c.cert_id)}</strong>`),
            kvRow('Recipient', escapeHtml(c.recipient_name)),
            kvRow('Template Theme', escapeHtml(c.template_theme || 'university_gold')),
            kvRow('S3 Key', escapeHtml(c.s3_key || '—')),
            kvRow('SHA-256 Digest', `<span title="${escapeHtml(c.sha256_hash)}">${escapeHtml(c.sha256_hash.slice(0, 24))}...</span>`),
            kvRow('Artifact KMS Sig', `<span style="color: var(--neon-green);">${escapeHtml((c.kms_signature || '').slice(0, 20))}... (ECDSA_SHA_256)</span>`),
            kvRow('Metadata KMS Sig', `<span style="color: var(--neon-green);">${escapeHtml((c.metadata_signature || '').slice(0, 20))}... (REAL PAPER)</span>`),
            kvRow('Registry Status', '<span style="color: var(--neon-green); font-weight: bold;">ACTIVE</span>')
        ].join('');

        document.getElementById('issuedCertPreview').src = `data:image/png;base64,${data.pngBase64}`;
        const presignedEl = document.getElementById('issuedPresignedLink');
        if (data.presignedUrl) {
            presignedEl.href = data.presignedUrl;
            presignedEl.classList.remove('hidden');
        } else {
            presignedEl.classList.add('hidden');
        }

        appendSessionLog(`Issued ${c.cert_id} -> KMS signed, S3 uploaded, DynamoDB stored.`);
        refreshMetrics();
    } catch (err) {
        alert(`Issuance failed: ${err.message}`);
    } finally {
        btn.disabled = false;
        btn.innerText = '[ MINT PNG + DUAL KMS SIGN + UPLOAD S3 ]';
    }
}

function downloadIssuedCertificate() {
    if (!lastIssuedCertificate) return;
    const { certificate, pngBase64 } = lastIssuedCertificate;
    const a = document.createElement('a');
    a.href = `data:image/png;base64,${pngBase64}`;
    a.download = `${certificate.cert_id}.png`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
}

// BULK ISSUANCE (CSV / JSON) + SES / STEP FUNCTIONS
function loadSampleBulkCsv() {
    const today = new Date().toISOString().slice(0, 10);
    document.getElementById('bulkInputText').value =
        `recipient_name, email, event_or_course, issue_date\n` +
        `Ananya Verma, ananya@campus.edu, Track 4 Real Paper Winner, ${today}\n` +
        `Rohan Das, rohan@campus.edu, Cloud Security Workshop, ${today}`;
}

function handleBulkFileUpload(event) {
    const file = event.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = function (e) {
        document.getElementById('bulkInputText').value = e.target.result;
    };
    reader.readAsText(file);
}

async function submitBulkIssuance() {
    const headers = getIssuerAuthHeaders();
    if (!headers) return;

    const csvText = document.getElementById('bulkInputText').value.trim();
    if (!csvText) {
        alert('Paste CSV or JSON recipients first, or click LOAD SAMPLE CSV.');
        return;
    }

    const btn = document.getElementById('bulkSubmitBtn');
    btn.disabled = true;
    btn.innerText = '[ EXECUTING BULK PIPELINE... ]';

    try {
        const res = await fetch('/api/certificates/bulk', {
            method: 'POST',
            headers,
            body: JSON.stringify({
                csvText,
                defaultIssuer: document.getElementById('bulkDefaultIssuer').value.trim(),
                defaultCategory: document.getElementById('bulkDefaultCategory').value,
                template_theme: document.getElementById('bulkDefaultTheme').value
            })
        });
        const data = await res.json();
        if (res.status === 401) {
            logoutIssuer();
            openAuthModal(data.error || 'Cognito session expired. Please sign in again.');
            return;
        }
        if (!res.ok || !data.success) throw new Error(data.error || 'Bulk issuance failed');

        const section = document.getElementById('bulkResultsSection');
        const banner = document.getElementById('bulkModeBanner');
        const tbody = document.getElementById('bulkResultsBody');
        section.classList.remove('hidden');

        if (data.mode === 'STEP_FUNCTIONS') {
            banner.innerText = `MODE: AWS STEP FUNCTIONS | Execution ARN: ${data.executionArn} | Count: ${data.count}`;
            tbody.innerHTML = `<tr><td colspan="6" style="color: var(--neon-green);">Step Functions execution started asynchronously for ${data.count} recipient(s).</td></tr>`;
        } else {
            banner.innerText = `MODE: DETERMINISTIC NODE STATE MACHINE | Processed: ${data.count} recipient(s)`;
            tbody.innerHTML = (data.results || [])
                .map((item) => {
                    if (!item.success) {
                        return `<tr><td>${escapeHtml(item.recipient_name)}</td><td colspan="5" style="color: var(--neon-red);">FAILED: ${escapeHtml(item.error)}</td></tr>`;
                    }
                    const linkHtml = item.presignedUrl
                        ? `<a href="${escapeHtml(item.presignedUrl)}" target="_blank" rel="noopener noreferrer" style="color: var(--neon-cyan);">S3 PNG</a>`
                        : '—';
                    return `
                        <tr>
                            <td>${escapeHtml(item.recipient_name)}<br><span style="color: var(--text-muted); font-size: 10px;">${escapeHtml(item.email || 'no email')}</span></td>
                            <td style="color: var(--neon-cyan); font-weight: bold;">${escapeHtml(item.cert_id)}</td>
                            <td style="font-size: 11px;">${escapeHtml(item.s3_key)}</td>
                            <td style="color: var(--neon-green); font-size: 11px;">ALL PASSED</td>
                            <td style="font-size: 11px;">${escapeHtml(item.steps?.ses_email || 'SKIPPED')}</td>
                            <td>${linkHtml}</td>
                        </tr>
                    `;
                })
                .join('');
        }

        refreshMetrics();
        appendSessionLog(`Bulk issuance finished (${data.mode}, ${data.count} item(s)).`);
    } catch (err) {
        alert(`Bulk issuance failed: ${err.message}`);
    } finally {
        btn.disabled = false;
        btn.innerText = '[ EXECUTE BULK ISSUANCE & SES WORKFLOW ]';
    }
}

// REGISTRY VIEW
async function loadRegistry() {
    const tbody = document.getElementById('registryTableBody');
    const search = (document.getElementById('registrySearch')?.value || '').trim();
    tbody.innerHTML = '<tr><td colspan="8" style="color: var(--text-muted);">Querying DynamoDB registry...</td></tr>';

    try {
        const res = await fetch(`/api/certificates${search ? `?search=${encodeURIComponent(search)}` : ''}`);
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Failed to load registry');

        if (!data.certificates || data.certificates.length === 0) {
            tbody.innerHTML = '<tr><td colspan="8" style="text-align: center; color: var(--text-muted);">No certificates found in DynamoDB registry.</td></tr>';
            return;
        }

        tbody.innerHTML = data.certificates
            .map((cert) => {
                const statusColor =
                    cert.status === 'ACTIVE'
                        ? 'var(--neon-green)'
                        : cert.status === 'FLAGGED'
                        ? 'var(--neon-yellow)'
                        : 'var(--neon-red)';
                const statusActions =
                    cert.status === 'ACTIVE'
                        ? `<button class="btn-warn" style="padding: 4px 8px; font-size: 10px; margin-right: 4px;" onclick="registryStatusAction('${escapeHtml(cert.cert_id)}', 'FLAGGED')">FLAG</button>` +
                          `<button class="btn-danger" style="padding: 4px 8px; font-size: 10px; margin-right: 4px;" onclick="registryStatusAction('${escapeHtml(cert.cert_id)}', 'REVOKED')">REVOKE</button>`
                        : `<span style="color: var(--text-muted); font-size: 10px; display: block; margin-bottom: 4px;">${escapeHtml(cert.status_reason || 'Immutable status recorded')}</span>`;

                const presignBtn = cert.s3_key
                    ? `<button class="btn-secondary" style="padding: 4px 8px; font-size: 10px;" onclick="openPresignedFromRegistry('${escapeHtml(cert.cert_id)}')">S3 PNG</button>`
                    : '';

                return `
                    <tr>
                        <td style="color: var(--neon-cyan); font-weight: bold;">${escapeHtml(cert.cert_id)}</td>
                        <td>${escapeHtml(cert.recipient_name)}</td>
                        <td>${escapeHtml(cert.issuer)}</td>
                        <td>${escapeHtml(cert.event_or_course)}</td>
                        <td>${escapeHtml(cert.issue_date)}</td>
                        <td title="${escapeHtml(cert.sha256_hash)}">
                            ${escapeHtml((cert.sha256_hash || '').slice(0, 12))}...<br>
                            <span style="color: ${cert.kms_signature ? 'var(--neon-green)' : 'var(--text-muted)'}; font-size: 10px;">
                                ${cert.kms_signature ? 'KMS ECDSA SIGNED' : 'NO KMS SIG'}
                            </span>
                        </td>
                        <td style="color: ${statusColor}; font-weight: bold;">${escapeHtml(cert.status)}</td>
                        <td>${statusActions}${presignBtn}</td>
                    </tr>
                `;
            })
            .join('');
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="8" style="color: var(--neon-red);">Error: ${escapeHtml(err.message)}</td></tr>`;
    }
}

async function openPresignedFromRegistry(certId) {
    try {
        const res = await fetch(`/api/certificates/${encodeURIComponent(certId)}/presign`);
        const data = await res.json();
        if (!res.ok || !data.presignedUrl) throw new Error(data.error || 'Could not generate S3 URL');
        window.open(data.presignedUrl, '_blank', 'noopener,noreferrer');
    } catch (err) {
        alert(`S3 download error: ${err.message}`);
    }
}

async function registryStatusAction(certId, newStatus) {
    const headers = getIssuerAuthHeaders();
    if (!headers) return;

    const reason = prompt(`Enter reason for setting ${certId} to ${newStatus} (immutable DynamoDB audit log):`);
    if (reason === null) return;

    try {
        const res = await fetch(`/api/certificates/${encodeURIComponent(certId)}/status`, {
            method: 'PATCH',
            headers,
            body: JSON.stringify({
                status: newStatus,
                reason: reason.trim() || `Marked ${newStatus} from Certificate Registry`
            })
        });
        const data = await res.json();
        if (res.status === 401) {
            logoutIssuer();
            openAuthModal(data.error || 'Cognito session expired. Please sign in again.');
            return;
        }
        if (!res.ok || !data.success) throw new Error(data.error || 'Status update failed');
        loadRegistry();
        refreshMetrics();
    } catch (err) {
        alert(`Status update failed: ${err.message}`);
    }
}

// IMMUTABLE AUDIT ARCHIVES VIEW
async function loadAuditArchives() {
    const tbody = document.getElementById('auditTableBody');
    tbody.innerHTML = '<tr><td colspan="7" style="color: var(--text-muted);">Querying immutable DynamoDB AuditLogs...</td></tr>';

    try {
        const res = await fetch('/api/audits');
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Failed to load audit archives');

        if (!data.audits || data.audits.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" style="text-align: center; color: var(--text-muted);">No audit logs recorded yet.</td></tr>';
            return;
        }

        tbody.innerHTML = data.audits
            .map((row) => {
                let color = 'var(--neon-yellow)';
                if (row.verdict === 'AUTHENTIC' || row.verdict === 'ISSUED') color = 'var(--neon-green)';
                if (row.verdict === 'TAMPERED' || row.verdict === 'REVOKED') color = 'var(--neon-red)';

                const ts = row.created_at ? new Date(row.created_at).toLocaleString() : '—';
                const hashMatchLabel =
                    row.hash_match === true ? 'HASH:OK' : row.hash_match === false ? 'HASH:FAIL' : '—';
                const kmsLabel =
                    row.kms_verified === true ? 'KMS:OK' : row.kms_verified === false ? 'KMS:FAIL' : '—';

                return `
                    <tr>
                        <td style="font-size: 11px; white-space: nowrap;">${escapeHtml(ts)}</td>
                        <td style="color: ${color}; font-weight: bold;">${escapeHtml(row.verdict)}</td>
                        <td style="color: var(--neon-cyan);">${escapeHtml(row.cert_id || 'UNREGISTERED')}</td>
                        <td style="font-size: 11px;">${escapeHtml(hashMatchLabel)}<br>${escapeHtml(kmsLabel)}</td>
                        <td title="${escapeHtml(row.uploaded_sha256 || '')}">${row.uploaded_sha256 ? escapeHtml(row.uploaded_sha256.slice(0, 14)) + '...' : '—'}</td>
                        <td>${escapeHtml(row.actor || 'SYSTEM')}</td>
                        <td style="max-width: 340px;">${escapeHtml(row.forensic_notes || '')}</td>
                    </tr>
                `;
            })
            .join('');
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="7" style="color: var(--neon-red);">Error: ${escapeHtml(err.message)}</td></tr>`;
    }
}

// SYSTEM TELEMETRY VIEW
async function fetchServerLogs() {
    const container = document.getElementById('serverLogsContainer');
    container.innerHTML = '&gt; Querying Node.js backend telemetry stream...';

    try {
        const res = await fetch('/api/logs');
        const data = await res.json();
        if (!data.success) throw new Error('Failed to parse telemetry response.');

        const gatewayLines = (data.logs || []).map(
            (log) => `&gt; [${escapeHtml(log.timestamp.substring(11, 19))}] [${escapeHtml(log.type)}]: ${escapeHtml(log.message)}`
        );
        const dbLines = (data.recentAudits || []).map(
            (a) => `&gt; [DDB_AUDIT ${escapeHtml(a.audit_id)}] [${escapeHtml(a.verdict)}] Cert=${escapeHtml(a.cert_id || 'NONE')} Actor=${escapeHtml(a.actor)} — ${escapeHtml(a.forensic_notes || '')}`
        );

        container.innerHTML = [...gatewayLines, '<br>--- RECENT DYNAMODB AUDIT EVENTS ---', ...dbLines].join('<br>');
    } catch (err) {
        container.innerHTML += `<br>FATAL: ${escapeHtml(err.message)}`;
    }
}
