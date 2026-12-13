require('dotenv').config();
const { S3Client, PutObjectCommand, GetObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');
const { SESClient, SendEmailCommand } = require('@aws-sdk/client-ses');
const { SFNClient, StartExecutionCommand } = require('@aws-sdk/client-sfn');
const {
    CognitoIdentityProviderClient,
    InitiateAuthCommand,
    RespondToAuthChallengeCommand,
    SignUpCommand,
    ConfirmSignUpCommand
} = require('@aws-sdk/client-cognito-identity-provider');
const {
    signDigestWithKms,
    verifyDigestWithKms,
    buildCanonicalMetadataJson,
    computeMetadataSha256,
    signMetadataWithKms,
    verifyMetadataWithKms
} = require('./kmsService');

const REGION = process.env.AWS_REGION || 'us-east-1';

const s3Client = new S3Client({ region: REGION });
const sesClient = new SESClient({ region: REGION });
const sfnClient = new SFNClient({ region: REGION });
const cognitoClient = new CognitoIdentityProviderClient({ region: REGION });

/**
 * Uploads certificate PNG artifact to S3 under certificates/{cert_id}.png.
 */
async function uploadCertificateToS3(certId, pngBuffer) {
    const bucket = process.env.S3_BUCKET_NAME;
    if (!bucket) {
        throw new Error('S3_BUCKET_NAME is not configured in environment.');
    }

    const s3Key = `certificates/${certId}.png`;
    await s3Client.send(
        new PutObjectCommand({
            Bucket: bucket,
            Key: s3Key,
            Body: pngBuffer,
            ContentType: 'image/png',
            Metadata: {
                cert_id: certId
            }
        })
    );

    return { bucket, s3Key };
}

/**
 * Generates a short-lived S3 presigned GET URL for downloading a certificate artifact.
 */
async function getCertificatePresignedUrl(s3Key, expiresInSeconds = 900) {
    const bucket = process.env.S3_BUCKET_NAME;
    if (!bucket || !s3Key) return null;

    const command = new GetObjectCommand({
        Bucket: bucket,
        Key: s3Key
    });
    return getSignedUrl(s3Client, command, { expiresIn: expiresInSeconds });
}

/**
 * Sends a certificate notification email via Amazon SES with graceful sandbox fallback.
 */
async function sendCertificateEmail({ toEmail, recipientName, issuer, eventOrCourse, certId, presignedUrl }) {
    if (!toEmail) {
        return { sent: false, sandboxFallback: false, reason: 'No recipient email provided.' };
    }

    const fromEmail = process.env.SES_FROM_EMAIL || process.env.SES_SENDER_EMAIL || toEmail;

    try {
        const result = await sesClient.send(
            new SendEmailCommand({
                Source: fromEmail,
                Destination: {
                    ToAddresses: [toEmail]
                },
                Message: {
                    Subject: {
                        Data: `[VerifAI] Your Verified Certificate: ${eventOrCourse} (${certId})`
                    },
                    Body: {
                        Text: {
                            Data:
                                `Hello ${recipientName},\n\n` +
                                `${issuer} has issued a cryptographically signed certificate for "${eventOrCourse}".\n\n` +
                                `Certificate ID: ${certId}\n` +
                                `Download Link (valid 15 mins): ${presignedUrl}\n\n` +
                                `You can verify this certificate anytime on VerifAI.`
                        },
                        Html: {
                            Data:
                                `<p>Hello <strong>${recipientName}</strong>,</p>` +
                                `<p><strong>${issuer}</strong> has issued a cryptographically signed certificate for <em>${eventOrCourse}</em>.</p>` +
                                `<p><strong>Certificate ID:</strong> <code>${certId}</code></p>` +
                                `<p><a href="${presignedUrl}">Download Official Certificate PNG (valid 15 minutes)</a></p>`
                        }
                    }
                }
            })
        );

        return { sent: true, sandboxFallback: false, messageId: result.MessageId };
    } catch (err) {
        // Graceful fallback when SES account is in sandbox mode or sender/recipient is unverified
        return {
            sent: false,
            sandboxFallback: true,
            reason: err.message
        };
    }
}

/**
 * Triggers an AWS Step Functions execution when STEP_FUNCTIONS_ARN is configured.
 */
async function startStepFunctionsBulk(payload) {
    const stateMachineArn = process.env.STEP_FUNCTIONS_ARN;
    if (!stateMachineArn) {
        return null;
    }

    const result = await sfnClient.send(
        new StartExecutionCommand({
            stateMachineArn,
            input: JSON.stringify(payload)
        })
    );

    return {
        executionArn: result.executionArn,
        startDate: result.startDate
    };
}

/**
 * Cognito User Pool authentication helpers.
 */
async function loginWithCognito(username, password) {
    const clientId = process.env.COGNITO_CLIENT_ID;
    if (!clientId) {
        throw new Error('COGNITO_CLIENT_ID is not configured.');
    }

    const res = await cognitoClient.send(
        new InitiateAuthCommand({
            AuthFlow: 'USER_PASSWORD_AUTH',
            ClientId: clientId,
            AuthParameters: {
                USERNAME: username,
                PASSWORD: password
            }
        })
    );

    if (res.ChallengeName === 'NEW_PASSWORD_REQUIRED') {
        return {
            challengeName: res.ChallengeName,
            session: res.Session
        };
    }

    const auth = res.AuthenticationResult || {};
    return {
        idToken: auth.IdToken,
        accessToken: auth.AccessToken,
        refreshToken: auth.RefreshToken,
        expiresIn: auth.ExpiresIn
    };
}

async function respondNewPasswordChallenge(username, newPassword, session) {
    const clientId = process.env.COGNITO_CLIENT_ID;
    const res = await cognitoClient.send(
        new RespondToAuthChallengeCommand({
            ClientId: clientId,
            ChallengeName: 'NEW_PASSWORD_REQUIRED',
            Session: session,
            ChallengeResponses: {
                USERNAME: username,
                NEW_PASSWORD: newPassword
            }
        })
    );

    const auth = res.AuthenticationResult || {};
    return {
        idToken: auth.IdToken,
        accessToken: auth.AccessToken,
        refreshToken: auth.RefreshToken,
        expiresIn: auth.ExpiresIn
    };
}

async function signUpWithCognito({ username, password, email, name }) {
    const clientId = process.env.COGNITO_CLIENT_ID;
    if (!clientId) {
        throw new Error('COGNITO_CLIENT_ID is not configured.');
    }

    const attributes = [{ Name: 'email', Value: email || username }];
    if (name) {
        attributes.push({ Name: 'name', Value: name });
    }

    const res = await cognitoClient.send(
        new SignUpCommand({
            ClientId: clientId,
            Username: username,
            Password: password,
            UserAttributes: attributes
        })
    );

    return {
        userConfirmed: Boolean(res.UserConfirmed),
        userSub: res.UserSub,
        codeDeliveryDetails: res.CodeDeliveryDetails || null
    };
}

async function confirmSignUpWithCognito(username, confirmationCode) {
    const clientId = process.env.COGNITO_CLIENT_ID;
    await cognitoClient.send(
        new ConfirmSignUpCommand({
            ClientId: clientId,
            Username: username,
            ConfirmationCode: confirmationCode
        })
    );
    return { confirmed: true };
}

module.exports = {
    REGION,
    signDigestWithKms,
    verifyDigestWithKms,
    buildCanonicalMetadataJson,
    computeMetadataSha256,
    signMetadataWithKms,
    verifyMetadataWithKms,
    uploadCertificateToS3,
    getCertificatePresignedUrl,
    sendCertificateEmail,
    startStepFunctionsBulk,
    loginWithCognito,
    respondNewPasswordChallenge,
    signUpWithCognito,
    confirmSignUpWithCognito
};
