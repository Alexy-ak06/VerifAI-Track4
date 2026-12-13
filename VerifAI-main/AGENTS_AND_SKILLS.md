# Agent & Skill Documentation: VerifAI

## Custom Agent
- **Name**: `VerifAIForensicAgent`
- **Role**: Performs Layer 2 visual forensic inspection on campus degrees, internship letters, hackathon awards, and workshop certificates using `qwen/qwen3.8-27b` on Groq LPU.

## Custom Skill
- **Name**: `CertificateVerificationSkill`
- **Description**: Pairs Layer 1 cryptographic SHA-256 + QR registry checks in PostgreSQL with Layer 2 multimodal visual tampering detection to output a deterministic verdict (`AUTHENTIC`, `TAMPERED`, or `UNVERIFIED`) and an immutable audit entry.
