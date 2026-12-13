require('dotenv').config();
const { CognitoJwtVerifier } = require('aws-jwt-verify');

let cachedVerifier = null;

function getVerifier() {
    if (cachedVerifier) return cachedVerifier;

    const userPoolId = process.env.COGNITO_USER_POOL_ID;
    const clientId = process.env.COGNITO_CLIENT_ID;

    if (!userPoolId || !clientId) {
        throw new Error('Cognito configuration missing: COGNITO_USER_POOL_ID and COGNITO_CLIENT_ID are required.');
    }

    cachedVerifier = CognitoJwtVerifier.create({
        userPoolId,
        tokenUse: 'id',
        clientId
    });
    return cachedVerifier;
}

/**
 * Express middleware enforcing a valid Amazon Cognito ID token on issuer-only endpoints.
 */
async function requireCognitoIssuer(req, res, next) {
    try {
        const authHeader = req.headers.authorization || '';
        const match = authHeader.match(/^Bearer\s+(.+)$/i);
        if (!match) {
            return res.status(401).json({
                error: 'Issuer authentication required. Please sign in with Amazon Cognito.'
            });
        }

        const token = match[1].trim();
        const verifier = getVerifier();
        const payload = await verifier.verify(token);

        req.issuerUser = {
            sub: payload.sub,
            email: payload.email || null,
            username: payload['cognito:username'] || payload.email || payload.sub
        };

        next();
    } catch (err) {
        return res.status(401).json({
            error: `Invalid or expired Cognito token: ${err.message}`
        });
    }
}

module.exports = {
    requireCognitoIssuer,
    getVerifier
};
