# Backend Security Checklist (NestJS + MongoDB + Web3)

Static-analysis checklist scoped to this stack, deduped from OWASP ASVS 5.0 + API Security Top 10 (2023) + stack-specific research, each mapped to where it appears in the code and scored with CVSS v4.0.

**scope** — `js` = TypeScript/NestJS source · `config` = bootstrap/env/config · (runtime/infra items are out of static scope).

Total: **42** checks.

Severity: High 22 · Medium 12 · Low 5 · Critical 3 · None 0


## Authorization  (5)

| ID | Issue | Sev (CVSS) | Scope | What to look for | Refs |
|----|-------|-----------|-------|------------------|------|
| BE-001 | Broken object-level authorization (BOLA/IDOR) | High (8.6) | `js` | Handler/service loads a resource by id from @Param/@Query/body and returns/mutates it WITHOUT checking it belongs to the authenticated user (req.user). Look in controllers/services that take an id and call Model.findById/findOne/updateOne. | API1:2023; ASVS V8 |
| BE-002 | Broken function-level authorization (missing Guards/Roles) | High (8.6) | `js` | Privileged routes (admin, internal, withdrawal) lack @UseGuards(AuthGuard/RolesGuard) or a @Roles check, or a global guard is missing; routes unintentionally public (no guard, no @Public discipline). | API5:2023; ASVS V8 |
| BE-003 | Mass assignment / over-posting | High (8.6) | `js` | Model.create(req.body) / .updateOne(filter, req.body) / Object.assign(doc, body) without an allowlisted DTO; attacker sets privileged fields (role, isAdmin, balance, kycStatus). | API3:2023; ASVS V2 |
| BE-004 | Excessive data exposure in responses | High (7.1) | `js` | Returning raw Mongoose documents (password/hash, refresh tokens, secrets, internal flags) without select('-...')/projection, @Exclude + ClassSerializerInterceptor, or a response DTO. | API3:2023; ASVS V14 |
| BE-005 | Global ValidationPipe not enforced (whitelist) | Low (2.3) | `config` | main.ts lacks app.useGlobalPipes(new ValidationPipe({whitelist:true, forbidNonWhitelisted:true, transform:true})); unknown fields pass through (enables over-posting). | API3:2023; ASVS V2 |

## Authentication  (5)

| ID | Issue | Sev (CVSS) | Scope | What to look for | Refs |
|----|-------|-----------|-------|------------------|------|
| BE-006 | Insecure JWT verification | Critical (9.3) | `js` | jwt.verify/JwtService configured with alg 'none' allowed, a weak/shared/hardcoded secret, no audience/issuer check, or no expiry; or jwt.decode used in place of verify. | API2:2023; ASVS V9 |
| BE-007 | Privileges trusted from token/client claims | High (8.6) | `js` | Authorization decisions read role/permissions/isAdmin directly from JWT claims or request body without server-side re-check against the DB. | API2/API5; ASVS V8 |
| BE-008 | Weak password storage | High (8.2) | `js` | Passwords hashed with a fast/weak function (MD5/SHA1/SHA256, no salt) instead of bcrypt/scrypt/argon2; or stored reversibly. | ASVS V6 |
| BE-009 | Refresh-token rotation & revocation missing | High (8.2) | `js` | Long-lived refresh tokens with no rotation on use and no server-side revocation/blacklist on logout or compromise. | ASVS V7 |
| BE-010 | No brute-force / lockout protection on auth | Medium (6.9) | `config` | Login / OTP / passkey endpoints have no @nestjs/throttler or lockout; enables credential stuffing & code guessing. | API4; ASVS V6 |

## Injection & Input Handling  (9)

| ID | Issue | Sev (CVSS) | Scope | What to look for | Refs |
|----|-------|-----------|-------|------------------|------|
| BE-011 | NoSQL operator injection | Critical (9.3) | `js` | Untrusted req.body/query/params placed directly in find/findOne/updateOne/deleteMany filters; attacker injects {$ne:null}/{$gt:''}/{$regex} to bypass auth or exfiltrate. Look for Model.findOne(req.body) / find(req.query). | API7; ASVS V1.2 |
| BE-012 | Server-side JS injection ($where / mapReduce / $function) | High (8.7) | `js` | Queries using $where, mapReduce, or $function with attacker-influenced strings; arbitrary JS in the DB engine. | API7; ASVS V1.2 |
| BE-013 | Mongoose populate({match}) injection | Medium (6.0) | `js` | Attacker-controlled object passed into .populate({match}); $where injection (CVE-2024-53900, CVE-2025-23061). Check Mongoose version is patched and match filters aren't user-built. | CVE-2024-53900; CVE-2025-23061 |
| BE-014 | No Mongo input sanitization ($/. keys) | Medium (6.3) | `config` | No express-mongo-sanitize / key-stripping of '$' and '.' on req.body/query/params before they reach Mongoose. | API7; ASVS V1.2 |
| BE-015 | OS command injection | High (8.7) | `js` | child_process exec/execSync/spawn with shell:true built from user input (string interpolation). | ASVS V1.2 |
| BE-016 | Path traversal in file access | High (7.1) | `js` | fs.readFile/createReadStream/res.sendFile/join with a user-supplied path/filename without normalization & containment. | ASVS V5 |
| BE-017 | Server-Side Request Forgery (SSRF) | High (8.3) | `js` | Server fetch/axios/got/http to a URL derived from user input (webhooks, RPC URL, image/url fields) without an allowlist; can reach internal services / cloud metadata. | API7 |
| BE-018 | Insecure deserialization / dynamic code | High (8.7) | `js` | eval/new Function/vm on untrusted input, unsafe JSON reviver, or deserializing attacker data into objects. | ASVS V15 |
| BE-019 | Missing input validation / DTO | Low (2.3) | `js` | Controller body/param/query not bound to a class-validator DTO; unvalidated types/ranges flow into queries and logic. | API8; ASVS V2 |

## Cryptography  (4)

| ID | Issue | Sev (CVSS) | Scope | What to look for | Refs |
|----|-------|-----------|-------|------------------|------|
| BE-020 | Weak / broken cryptographic algorithm | Medium (6.0) | `js` | DES/3DES/RC4/Blowfish or MD5/SHA1 used for security (signing, integrity, password/token hashing). | ASVS V11 |
| BE-021 | Insecure randomness for security values | High (8.2) | `js` | Math.random()/Date.now() for tokens, session ids, nonces, OTPs, API keys; must use node:crypto randomBytes / randomUUID. | ASVS V11 |
| BE-022 | Hardcoded cryptographic keys / IV | Medium (6.0) | `js` | Symmetric keys, signing secrets, or static/zero IVs as string literals in code or config. | ASVS V11 |
| BE-023 | Sensitive data not encrypted at rest | Medium (5.9) | `js` | Secrets/PII/financial fields written to MongoDB in plaintext (no app-layer encryption/field encryption) when they should be protected. | ASVS V14 |

## Web3 / Key Handling  (6)

| ID | Issue | Sev (CVSS) | Scope | What to look for | Refs |
|----|-------|-----------|-------|------------------|------|
| BE-024 | Private key / mnemonic stored insecurely | High (7.5) | `js` | Signing keys or seed phrases in MongoDB, env, or code instead of HSM/KMS/MPC; custodial key compromise leads to fund loss. Look in wallet/signer services and schemas. | ASVS V11; custody |
| BE-025 | Signing of unvalidated payloads | High (8.7) | `js` | Signer service signs arbitrary/attacker-influenced transactions or messages without validating recipient/amount/chainId/intent against business rules. | API6; custody |
| BE-026 | Missing transaction validation & replay protection | High (7.1) | `js` | Transfer/withdraw flows don't validate amount/recipient/chainId or enforce nonce/idempotency keys; replay or forged-request risk. | API6; ASVS V2 |
| BE-027 | Weak authz/limits on signing & withdrawal flows | High (8.6) | `js` | Withdrawal/signing endpoints lack strong authn+authz, approval steps, and per-user/velocity limits (sensitive business flow abuse). | API6; API5 |
| BE-028 | Unverified webhook / callback signatures | High (8.7) | `js` | Deposit/payment/provider callbacks processed without verifying HMAC/signature and source; forged deposits/credits. | API10 |
| BE-029 | Blindly trusting RPC / on-chain data | Medium (6.0) | `js` | Balances/confirmations/events from RPC or indexers used without validation, confirmation thresholds, or reorg handling. | API10 |

## Configuration & Misconfig  (9)

| ID | Issue | Sev (CVSS) | Scope | What to look for | Refs |
|----|-------|-----------|-------|------------------|------|
| BE-030 | Hardcoded / committed secrets | High (7.4) | `config` | API keys, DB URIs, JWT/signing secrets, provider keys, or private keys in code, committed .env, or config files. | API8; ASVS V13 |
| BE-031 | CORS misconfiguration | Medium (5.9) | `config` | enableCors with origin '*'/true together with credentials:true, or an over-broad/reflected origin allowlist. | API8; ASVS V3 |
| BE-032 | Missing rate limiting / throttling | Medium (6.9) | `config` | No @nestjs/throttler or gateway limits on the API (esp. auth, OTP, withdrawal); brute force, abuse, cost. | API4 |
| BE-033 | Security headers not set (helmet) | Low (2.3) | `config` | helmet (or equivalent) not applied in bootstrap; missing HSTS / no-sniff / etc. | API8; ASVS V13 |
| BE-034 | Verbose errors / stack traces leaked | Medium (6.9) | `js` | Exceptions return stack traces or internal details (no global exception filter, debug enabled in prod). | API8; ASVS V16 |
| BE-035 | Dependencies with known vulnerabilities | Medium (6.3) | `config` | Outdated/vulnerable packages in package.json/lockfile; no npm/yarn audit or SCA in CI. | API8; ASVS V15 |
| BE-036 | Outbound TLS validation disabled | High (8.3) | `config` | NODE_TLS_REJECT_UNAUTHORIZED=0 or rejectUnauthorized:false on outbound HTTPS (RPC, providers). | ASVS V12 |
| BE-037 | Debug / non-prod / undocumented endpoints exposed | Medium (6.3) | `js` | Debug, test, swagger-in-prod, or unauth health/admin endpoints reachable; improper API inventory. | API9; ASVS V13 |
| BE-038 | MongoDB connection without auth / exposed | Critical (9.1) | `config` | Mongoose connection string without credentials/TLS, or instance reachable without auth. | API8; ASVS V13 |

## Logging & Error Handling  (2)

| ID | Issue | Sev (CVSS) | Scope | What to look for | Refs |
|----|-------|-----------|-------|------------------|------|
| BE-039 | Sensitive data written to logs | Low (2.0) | `js` | Logger/console outputs tokens, secrets, private keys, full request/response bodies, or PII. | ASVS V16 |
| BE-040 | Missing security logging for auth/authz events | Low (2.1) | `js` | No audit logging of logins, privilege changes, withdrawals, signing — hampers detection/forensics. | ASVS V16 |

## File Handling  (1)

| ID | Issue | Sev (CVSS) | Scope | What to look for | Refs |
|----|-------|-----------|-------|------------------|------|
| BE-041 | Unrestricted file upload | High (8.6) | `js` | Upload endpoints (Multer) without content-type/extension/size validation or safe storage; potential RCE/storage abuse. | ASVS V5 |

## OAuth / Tokens  (1)

| ID | Issue | Sev (CVSS) | Scope | What to look for | Refs |
|----|-------|-----------|-------|------------------|------|
| BE-042 | OAuth/OIDC client misconfiguration | High (7.0) | `js` | Implicit flow, missing PKCE, unvalidated/loose redirect_uri, or client secret handling issues in the OAuth/OIDC integration. | ASVS V10 |
