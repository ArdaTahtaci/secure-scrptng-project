# CWE-863: Incorrect Authorization
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/863.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Class
Also known as: AuthZ

## Description
[CWE-863: Incorrect Authorization › Description]

The product performs an authorization check when an actor attempts to access a resource or perform an action, but it does not correctly perform the check.

## Vulnerable Code Patterns
[CWE-863: Incorrect Authorization › Vulnerable Code Patterns]

Typical vulnerable code for CWE-863 (Incorrect Authorization), curated by this project (not MITRE text):
- Role from client: if (req.body.role === 'admin')  req.headers['x-user-role']  request.cookies.get('is_admin')
- Wrong check: if user.is_authenticated: allow admin action  checks login instead of permission
- Python: if user.role != 'banned': allow  denylist instead of allowlist  case-sensitive role compare 'Admin' vs 'admin'
- Java Spring: antMatchers("/admin").hasRole("ADMIN") but /admin/ or /ADMIN path variants unprotected  check on GET but not POST
- Ownership: if (doc.ownerId == req.query.userId)  compares to client-supplied id instead of session user
- JWT: trusting claims without verify  jwt.decode(token) instead of jwt.verify  alg none accepted

Fix for CWE-863: Derive identity and roles only from the verified server-side session or validated token, use allowlist/deny-by-default policy checks for the specific action and resource, and apply them consistently to all methods and paths.
See: Authorization Cheat Sheet, JSON Web Token Cheat Sheet.

## Common Consequences
[CWE-863: Incorrect Authorization › Common Consequences]

- Scope: Confidentiality; Impact: Read Application Data, Read Files or Directories. An attacker could bypass intended access restrictions to read sensitive data, either by reading the data directly from a data store that is not correctly restricted, or by accessing insufficiently-protected, privileged functionality to read the data.
- Scope: Integrity; Impact: Modify Application Data, Modify Files or Directories. An attacker could bypass intended access restrictions to modify sensitive data, either by writing the data directly to a data store that is not correctly restricted, or by accessing insufficiently-protected, privileged functionality to write the data.
- Scope: Access Control; Impact: Gain Privileges or Assume Identity, Bypass Protection Mechanism. An attacker could bypass intended access restrictions to gain privileges by modifying or reading critical data directly, or by accessing privileged functionality.
- Scope: Confidentiality, Integrity, Availability; Impact: Execute Unauthorized Code or Commands. An attacker could use elevated privileges to execute unauthorized commands or code.
- Scope: Availability; Impact: DoS: Crash, Exit, or Restart, DoS: Resource Consumption (CPU), DoS: Resource Consumption (Memory), DoS: Resource Consumption (Other). An attacker could gain unauthorized access to resources on the system and excessively consume those resources, leading to a denial of service.

## Potential Mitigations
[CWE-863: Incorrect Authorization › Potential Mitigations]

**Phase: Architecture and Design**

Divide the product into anonymous, normal, privileged, and administrative areas. Reduce the attack surface by carefully mapping roles with data and functionality. Use role-based access control (RBAC) [REF-229] to enforce the roles at the appropriate boundaries.

Note that this approach may not protect against horizontal authorization, i.e., it will not protect a user from attacking others with the same role.

**Phase: Architecture and Design**

Ensure that access control checks are performed related to the business logic. These checks may be different than the access control checks that are applied to more generic resources such as files, connections, processes, memory, and database records. For example, a database may restrict access for medical records to a specific database user, but each record might only be intended to be accessible to the patient and the patient's doctor [REF-7].

[CWE-863: Incorrect Authorization › Potential Mitigations]

**Phase: Architecture and Design** (Strategy: Libraries or Frameworks)

Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid.

For example, consider using authorization frameworks such as the JAAS Authorization Framework [REF-233] and the OWASP ESAPI Access Control feature [REF-45].

**Phase: Architecture and Design**

For web applications, make sure that the access control mechanism is enforced correctly at the server side on every page. Users should not be able to access any unauthorized functionality or information by simply requesting direct access to that page.

One way to do this is to ensure that all pages containing sensitive information are not cached, and that all such pages restrict access to requests that are accompanied by an active and authenticated session token associated with a user who has the required permissions to access that page.

[CWE-863: Incorrect Authorization › Potential Mitigations]

**Phase: System Configuration, Installation**

Use the access control capabilities of your operating system and server environment and define your access control lists accordingly. Use a "default deny" policy when defining these ACLs.

## Demonstrative Examples
[CWE-863: Incorrect Authorization › Demonstrative Examples]

### Example 1
[CWE-863: Incorrect Authorization › Demonstrative Examples › Example 1]

The following code could be for a medical records application. It displays a record to already authenticated users, confirming the user's authorization using a value stored in a cookie.

*Example code (Bad, PHP):*

```php
$role = $_COOKIES['role'];
if (!$role) {
    $role = getRole('user');
    if ($role) {
        // save the cookie to send out in future responses
        setcookie("role", $role, time()+60*60*2);
    }
    else{
        ShowLoginScreen();
        die("\n");
    }
}
if ($role == 'Reader') {
    DisplayMedicalHistory($_POST['patient_ID']);
}
else{
    die("You are not Authorized to view this record\n");
}
```

The programmer expects that the cookie will only be set when getRole() succeeds. The programmer even diligently specifies a 2-hour expiration for the cookie. However, the attacker can easily set the "role" cookie to the value "Reader". As a result, the $role variable is "Reader", and getRole() is never invoked. The attacker has bypassed the authorization system.

## Related Weaknesses
[CWE-863: Incorrect Authorization › Related Weaknesses]

- ChildOf CWE-285: Improper Authorization
- ChildOf CWE-284: Improper Access Control

Related OWASP Cheat Sheets: Authorization Cheat Sheet
