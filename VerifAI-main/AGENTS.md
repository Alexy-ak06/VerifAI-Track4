# Agent Execution Rules & Governance: VerifAI

1. **Human Oversight First**: Automated verification provides cryptographic (SHA-256 + AWS KMS) and AI forensic evidence, while manual certificate status overrides, flagging, and revocation require explicit authenticated issuer intervention.
2. **Deterministic Citations**: Verification verdicts (`AUTHENTIC`, `TAMPERED`, `UNVERIFIED`) must explicitly cite Layer 1 cryptographic/registry findings (SHA-256 digest match, AWS KMS `ECDSA_SHA_256` signature status, QR `cert_id`, DynamoDB registry status) and Layer 2 AI visual forensic indicators.
3. **Immutable Auditing Standard**: All certificate issuances, bulk workflows, automated verifications, and human flag/revoke actions must append immutable, timestamped entries to Amazon DynamoDB (`VerifAI_AuditLogs`)—records are never purged or deleted.
