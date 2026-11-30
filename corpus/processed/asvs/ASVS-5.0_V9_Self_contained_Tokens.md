# OWASP ASVS 5.0 — V9 Self-contained Tokens
Source: OWASP ASVS 5.0
URL: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x18-V9-Self-contained-Tokens.md
Version: ASVS 5.0.0 (tag v5.0.0_release)
License: CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/)

## V9.1 Token source and integrity
[OWASP ASVS 5.0: V9 Self-contained Tokens › V9.1 Token source and integrity]

ASVS 5.0 · V9.1.1 · Level 1 — Verify that self-contained tokens are validated using their digital signature or MAC to protect against tampering before accepting the token's contents.

ASVS 5.0 · V9.1.2 · Level 1 — Verify that only algorithms on an allowlist can be used to create and verify self-contained tokens, for a given context. The allowlist must include the permitted algorithms, ideally only either symmetric or asymmetric algorithms, and must not include the 'None' algorithm. If both symmetric and asymmetric must be supported, additional controls will be needed to prevent key confusion.

ASVS 5.0 · V9.1.3 · Level 1 — Verify that key material that is used to validate self-contained tokens is from trusted pre-configured sources for the token issuer, preventing attackers from specifying untrusted sources and keys. For JWTs and other JWS structures, headers such as 'jku', 'x5u', and 'jwk' must be validated against an allowlist of trusted sources.

## V9.2 Token content
[OWASP ASVS 5.0: V9 Self-contained Tokens › V9.2 Token content]

ASVS 5.0 · V9.2.1 · Level 1 — Verify that, if a validity time span is present in the token data, the token and its content are accepted only if the verification time is within this validity time span. For example, for JWTs, the claims 'nbf' and 'exp' must be verified.

ASVS 5.0 · V9.2.2 · Level 2 — Verify that the service receiving a token validates the token to be the correct type and is meant for the intended purpose before accepting the token's contents. For example, only access tokens can be accepted for authorization decisions and only ID Tokens can be used for proving user authentication.

ASVS 5.0 · V9.2.3 · Level 2 — Verify that the service only accepts tokens which are intended for use with that service (audience). For JWTs, this can be achieved by validating the 'aud' claim against an allowlist defined in the service.

[OWASP ASVS 5.0: V9 Self-contained Tokens › V9.2 Token content]

ASVS 5.0 · V9.2.4 · Level 2 — Verify that, if a token issuer uses the same private key for issuing tokens to different audiences, the issued tokens contain an audience restriction that uniquely identifies the intended audiences. This will prevent a token from being reused with an unintended audience. If the audience identifier is dynamically provisioned, the token issuer must validate these audiences in order to make sure that they do not result in audience impersonation.
