# VerifAI | AWS Serverless Campus & Event Certificate Verification

**Hackathon Track 4: "Real Paper — Prove a certificate is genuine"**

VerifAI is a certificate issuance and two-layer verification platform for campus degrees, internship letters, hackathon awards, and workshop certificates. It combines Amazon DynamoDB, Amazon S3, AWS KMS asymmetric `ECDSA_SHA_256` signatures, Amazon Cognito issuer authentication, Amazon SES / Step Functions bulk workflows, native PDF support, and Groq LPU `qwen/qwen3.8-27b` visual forensics.

## Key Features

- **Cognito-Protected Single & Bulk Issuance (`POST /api/certificates/issue`, `POST /api/certificates/bulk`)**:
  - Generates unique Certificate IDs with an embedded QR code (`cert_id`), computes the PNG's SHA-256 digest, signs the 32-byte digest with AWS KMS (`ECDSA_SHA_256`), uploads the PNG to S3 (`certificates/{cert_id}.png`), stores metadata + signature in DynamoDB, and returns a short-lived S3 presigned URL.
  - Supports CSV/JSON bulk issuance via AWS Step Functions (`STEP_FUNCTIONS_ARN`) or a deterministic Node state machine with Amazon SES email delivery (graceful sandbox fallback).
- **Two-Layer Verification (`POST /api/verify`)**:
  - **Layer 1 (Cryptographic, KMS & DynamoDB)**: Converts PDF page 1 to PNG via `pdf-to-png-converter` (if `.pdf`), computes SHA-256, decodes QR `cert_id`, looks up `VerifAI_Certificates` in DynamoDB, and verifies the stored `kms_signature` via KMS `VerifyCommand` (`KMS SIGNATURE: VERIFIED` / `INVALID`).
  - **Layer 2 (AI Visual Forensics)**: Evaluates the normalized image using `qwen/qwen3.8-27b` on Groq LPU to extract metadata and detect visual tampering (font mismatches, warped seals/logos, edited text).
- **Decisive Verdicts**: Returns `AUTHENTIC`, `TAMPERED`, or `UNVERIFIED` and appends an immutable entry to `VerifAI_AuditLogs` in DynamoDB.
- **Issuer Auth Modal**: Browser modal authenticating issuers via Cognito `InitiateAuthCommand` (`USER_PASSWORD_AUTH`) and attaching `Authorization: Bearer <idToken>` to protected routes.

## Environment Variables

Configure `.env` with:
- `PORT=3000`
- `GROQ_API_KEY=...`
- `AWS_REGION=...`
- `DYNAMODB_CERT_TABLE=VerifAI_Certificates`
- `DYNAMODB_AUDIT_TABLE=VerifAI_AuditLogs`
- `S3_BUCKET_NAME=...`
- `KMS_KEY_ID=...`
- `COGNITO_USER_POOL_ID=...`
- `COGNITO_CLIENT_ID=...`
- Optional: `STEP_FUNCTIONS_ARN=...`, `SES_FROM_EMAIL=...`

## Setup & Run

```bash
npm install
node server.js
```

Open `http://localhost:3000`.
