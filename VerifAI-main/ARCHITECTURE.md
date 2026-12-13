# Architecture Document: VerifAI

## Overview
VerifAI is an AWS serverless-backed **Campus & Event Certificate Verification Platform** built for Hackathon Track 4: **"Real Paper — Prove a certificate is genuine"**. It issues tamper-evident PNG certificates (degrees, internship letters, hackathon awards, and workshop certificates) signed with AWS KMS, stored in Amazon S3, and indexed in Amazon DynamoDB, while verifying uploaded PNG, JPEG, and PDF credentials using cryptographic verification plus Groq `qwen/qwen3.8-27b` visual forensics.

## AWS Architecture Diagram

```mermaid
flowchart LR
    UI["Frontend SPA (public/)"] -->|"Bearer idToken (Issuer) / Public (Verify)"| API["Express Gateway (server.js / routes)"]
    UI -->|"InitiateAuth / SignUp"| COG["Amazon Cognito User Pool"]
    API -->|"aws-jwt-verify"| COG
    API -->|"Sign / Verify (ECDSA_SHA_256)"| KMS["AWS KMS Asymmetric Key"]
    API -->|"PutObject + Presigned URL"| S3["Amazon S3 Bucket"]
    API -->|"Put / Get / Update / Scan"| DDB["Amazon DynamoDB (VerifAI_Certificates & VerifAI_AuditLogs)"]
    API -->|"StartExecution (if configured) or Node Pipeline"| SFN["AWS Step Functions / Node State Machine"]
    SFN -->|"SendEmailCommand (sandbox fallback)"| SES["Amazon SES"]
    API -->|"Layer 2 Visual Forensics"| GROQ["Groq LPU (qwen/qwen3.8-27b)"]
```

## Components
- **Frontend (`public/index.html`, `public/style.css`, `public/app.js`)**: Single-Page Application featuring Cognito Issuer Login/Sign-Up modal, **Verify Certificate** (with scannable Verification Trust Report and collapsible Groq LPU telemetry drawer), **Issue Certificate** (single + CSV/JSON Bulk Issuance), **Certificate Registry**, **Audit Archives**, and **System Telemetry**.
- **Auth Middleware (`middleware/cognitoAuth.js`)**: Verifies Cognito ID tokens via `aws-jwt-verify` on `POST /api/certificates/issue`, `POST /api/certificates/bulk`, and `PATCH /api/certificates/:certId/status`. Verification, registry reads, and audit reads remain public.
- **Persistence (`db.js`)**: Amazon DynamoDB via `@aws-sdk/client-dynamodb` and `@aws-sdk/lib-dynamodb` (`VerifAI_Certificates` partitioned by `cert_id`, `VerifAI_AuditLogs` partitioned by `audit_id`).
- **AWS Trust & Delivery (`services/awsTrustService.js`)**:
  - **AWS KMS**: `SignCommand` (`MessageType: "DIGEST"`, `SigningAlgorithm: "ECDSA_SHA_256"`) during issuance and `VerifyCommand` during verification.
  - **Amazon S3**: Stores rendered PNGs under `certificates/{cert_id}.png` and issues short-lived presigned URLs via `@aws-sdk/s3-request-presigner`.
  - **Amazon Step Functions / SES**: Starts `StartExecutionCommand` if `STEP_FUNCTIONS_ARN` is set, or runs a deterministic Node state machine with `SendEmailCommand` (graceful sandbox fallback).
- **Document Pipeline (`services/certificateService.js`)**: PNG certificate rendering (`@napi-rs/canvas` + `qrcode`), SHA-256 hashing, `jsqr` QR decoding, and native PDF page 1 -> PNG conversion (`pdf-to-png-converter`).
- **AI Visual Forensics (`services/groqService.js`)**: Groq Cloud LPU (`qwen/qwen3.8-27b`) extracting certificate metadata and detecting visual tampering indicators.
