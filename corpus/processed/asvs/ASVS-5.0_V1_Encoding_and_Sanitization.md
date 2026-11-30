# OWASP ASVS 5.0 — V1 Encoding and Sanitization
Source: OWASP ASVS 5.0
URL: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x10-V1-Encoding-and-Sanitization.md
Version: ASVS 5.0.0 (tag v5.0.0_release)
License: CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/)

## V1.1 Encoding and Sanitization Architecture
[OWASP ASVS 5.0: V1 Encoding and Sanitization › V1.1 Encoding and Sanitization Architecture]

ASVS 5.0 · V1.1.1 · Level 2 — Verify that input is decoded or unescaped into a canonical form only once, it is only decoded when encoded data in that form is expected, and that this is done before processing the input further, for example it is not performed after input validation or sanitization.

ASVS 5.0 · V1.1.2 · Level 2 — Verify that the application performs output encoding and escaping either as a final step before being used by the interpreter for which it is intended or by the interpreter itself.

## V1.2 Injection Prevention
[OWASP ASVS 5.0: V1 Encoding and Sanitization › V1.2 Injection Prevention]

ASVS 5.0 · V1.2.1 · Level 1 — Verify that output encoding for an HTTP response, HTML document, or XML document is relevant for the context required, such as encoding the relevant characters for HTML elements, HTML attributes, HTML comments, CSS, or HTTP header fields, to avoid changing the message or document structure.

ASVS 5.0 · V1.2.2 · Level 1 — Verify that when dynamically building URLs, untrusted data is encoded according to its context (e.g., URL encoding or base64url encoding for query or path parameters). Ensure that only safe URL protocols are permitted (e.g., disallow javascript: or data:).

ASVS 5.0 · V1.2.3 · Level 1 — Verify that output encoding or escaping is used when dynamically building JavaScript content (including JSON), to avoid changing the message or document structure (to avoid JavaScript and JSON injection).

[OWASP ASVS 5.0: V1 Encoding and Sanitization › V1.2 Injection Prevention]

ASVS 5.0 · V1.2.4 · Level 1 — Verify that data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks. This is also relevant when writing stored procedures.

ASVS 5.0 · V1.2.5 · Level 1 — Verify that the application protects against OS command injection and that operating system calls use parameterized OS queries or use contextual command line output encoding.

ASVS 5.0 · V1.2.6 · Level 2 — Verify that the application protects against LDAP injection vulnerabilities, or that specific security controls to prevent LDAP injection have been implemented.

ASVS 5.0 · V1.2.7 · Level 2 — Verify that the application is protected against XPath injection attacks by using query parameterization or precompiled queries.

ASVS 5.0 · V1.2.8 · Level 2 — Verify that LaTeX processors are configured securely (such as not using the "--shell-escape" flag) and an allowlist of commands is used to prevent LaTeX injection attacks.

[OWASP ASVS 5.0: V1 Encoding and Sanitization › V1.2 Injection Prevention]

ASVS 5.0 · V1.2.9 · Level 2 — Verify that the application escapes special characters in regular expressions (typically using a backslash) to prevent them from being misinterpreted as metacharacters.

ASVS 5.0 · V1.2.10 · Level 3 — Verify that the application is protected against CSV and Formula Injection. The application must follow the escaping rules defined in RFC 4180 sections 2.6 and 2.7 when exporting CSV content. Additionally, when exporting to CSV or other spreadsheet formats (such as XLS, XLSX, or ODF), special characters (including '=', '+', '-', '@', '\t' (tab), and '\0' (null character)) must be escaped with a single quote if they appear as the first character in a field value.

## V1.3 Sanitization
[OWASP ASVS 5.0: V1 Encoding and Sanitization › V1.3 Sanitization]

ASVS 5.0 · V1.3.1 · Level 1 — Verify that all untrusted HTML input from WYSIWYG editors or similar is sanitized using a well-known and secure HTML sanitization library or framework feature.

ASVS 5.0 · V1.3.2 · Level 1 — Verify that the application avoids the use of eval() or other dynamic code execution features such as Spring Expression Language (SpEL). Where there is no alternative, any user input being included must be sanitized before being executed.

ASVS 5.0 · V1.3.3 · Level 2 — Verify that data being passed to a potentially dangerous context is sanitized beforehand to enforce safety measures, such as only allowing characters which are safe for this context and trimming input which is too long.

ASVS 5.0 · V1.3.4 · Level 2 — Verify that user-supplied Scalable Vector Graphics (SVG) scriptable content is validated or sanitized to contain only tags and attributes (such as draw graphics) that are safe for the application, e.g., do not contain scripts and foreignObject.

[OWASP ASVS 5.0: V1 Encoding and Sanitization › V1.3 Sanitization]

ASVS 5.0 · V1.3.5 · Level 2 — Verify that the application sanitizes or disables user-supplied scriptable or expression template language content, such as Markdown, CSS or XSL stylesheets, BBCode, or similar.

ASVS 5.0 · V1.3.6 · Level 2 — Verify that the application protects against Server-side Request Forgery (SSRF) attacks, by validating untrusted data against an allowlist of protocols, domains, paths and ports and sanitizing potentially dangerous characters before using the data to call another service.

ASVS 5.0 · V1.3.7 · Level 2 — Verify that the application protects against template injection attacks by not allowing templates to be built based on untrusted input. Where there is no alternative, any untrusted input being included dynamically during template creation must be sanitized or strictly validated.

ASVS 5.0 · V1.3.8 · Level 2 — Verify that the application appropriately sanitizes untrusted input before use in Java Naming and Directory Interface (JNDI) queries and that JNDI is configured securely to prevent JNDI injection attacks.

[OWASP ASVS 5.0: V1 Encoding and Sanitization › V1.3 Sanitization]

ASVS 5.0 · V1.3.9 · Level 2 — Verify that the application sanitizes content before it is sent to memcache to prevent injection attacks.

ASVS 5.0 · V1.3.10 · Level 2 — Verify that format strings which might resolve in an unexpected or malicious way when used are sanitized before being processed.

ASVS 5.0 · V1.3.11 · Level 2 — Verify that the application sanitizes user input before passing to mail systems to protect against SMTP or IMAP injection.

ASVS 5.0 · V1.3.12 · Level 3 — Verify that regular expressions are free from elements causing exponential backtracking, and ensure untrusted input is sanitized to mitigate ReDoS or Runaway Regex attacks.

## V1.4 Memory, String, and Unmanaged Code
[OWASP ASVS 5.0: V1 Encoding and Sanitization › V1.4 Memory, String, and Unmanaged Code]

ASVS 5.0 · V1.4.1 · Level 2 — Verify that the application uses memory-safe string, safer memory copy and pointer arithmetic to detect or prevent stack, buffer, or heap overflows.

ASVS 5.0 · V1.4.2 · Level 2 — Verify that sign, range, and input validation techniques are used to prevent integer overflows.

ASVS 5.0 · V1.4.3 · Level 2 — Verify that dynamically allocated memory and resources are released, and that references or pointers to freed memory are removed or set to null to prevent dangling pointers and use-after-free vulnerabilities.

## V1.5 Safe Deserialization
[OWASP ASVS 5.0: V1 Encoding and Sanitization › V1.5 Safe Deserialization]

ASVS 5.0 · V1.5.1 · Level 1 — Verify that the application configures XML parsers to use a restrictive configuration and that unsafe features such as resolving external entities are disabled to prevent XML eXternal Entity (XXE) attacks.

ASVS 5.0 · V1.5.2 · Level 2 — Verify that deserialization of untrusted data enforces safe input handling, such as using an allowlist of object types or restricting client-defined object types, to prevent deserialization attacks. Deserialization mechanisms that are explicitly defined as insecure must not be used with untrusted input.

ASVS 5.0 · V1.5.3 · Level 3 — Verify that different parsers used in the application for the same data type (e.g., JSON parsers, XML parsers, URL parsers), perform parsing in a consistent way and use the same character encoding mechanism to avoid issues such as JSON Interoperability vulnerabilities or different URI or file parsing behavior being exploited in Remote File Inclusion (RFI) or Server-side Request Forgery (SSRF) attacks.
