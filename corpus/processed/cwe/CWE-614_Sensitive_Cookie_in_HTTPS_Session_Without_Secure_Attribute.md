# CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/614.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Variant

## Description
[CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute › Description]

The Secure attribute for sensitive cookies in HTTPS sessions is not set.

## Vulnerable Code Patterns
[CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute › Vulnerable Code Patterns]

Typical vulnerable code for CWE-614 (Sensitive Cookie in HTTPS Session Without Secure Attribute), curated by this project (not MITRE text):
- Express: res.cookie('session', token, { httpOnly: true })  missing secure: true  express-session cookie: { secure: false }
- Flask: resp.set_cookie('auth', token)  set_cookie without secure=True  SESSION_COOKIE_SECURE = False
- Django: SESSION_COOKIE_SECURE = False  CSRF_COOKIE_SECURE = False
- Java: Cookie c = new Cookie("token", t); response.addCookie(c)  missing c.setSecure(true)  setSecure
- PHP: setcookie("session", $id, 0, "/")  secure flag false  session.cookie_secure = 0
- C#: HttpCookie Secure = false  requireSSL="false"  mixed HTTP/HTTPS site without HSTS

Fix for CWE-614: Set the Secure attribute (plus HttpOnly and SameSite) on all session and sensitive cookies, serve the whole site over HTTPS and enable HSTS.
See: Session Management Cheat Sheet, HTTP Headers Cheat Sheet.

## Common Consequences
[CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute › Common Consequences]

- Scope: Confidentiality; Impact: Read Application Data. Omitting the secure flag makes it possible for the user agent to send the cookies in plaintext over an HTTP session.

## Potential Mitigations
[CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute › Potential Mitigations]

**Phase: Implementation**

Always set the secure attribute when the cookie should be sent via HTTPS only.

## Demonstrative Examples
[CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute › Demonstrative Examples]

### Example 1
[CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute › Demonstrative Examples › Example 1]

The snippet of code below, taken from a servlet doPost() method, sets an accountID cookie (sensitive) without calling setSecure(true).

*Example code (Bad, Java):*

```java
Cookie c = new Cookie(ACCOUNT_ID, acctID);
response.addCookie(c);
```

## Related Weaknesses
[CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute › Related Weaknesses]

- ChildOf CWE-319: Cleartext Transmission of Sensitive Information

Related OWASP Cheat Sheets: Session Management Cheat Sheet
