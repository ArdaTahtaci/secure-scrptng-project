# CWE-306: Missing Authentication for Critical Functionality
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/306.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base

## Description
[CWE-306: Missing Authentication for Critical Functionality › Description]

The product does not perform any authentication for functionality that requires a provable user identity or consumes a significant amount of resources.

## Vulnerable Code Patterns
[CWE-306: Missing Authentication for Critical Functionality › Vulnerable Code Patterns]

Typical vulnerable code for CWE-306 (Missing Authentication for Critical Function), curated by this project (not MITRE text):
- Flask: @app.route('/admin/reset', methods=['POST'])  no @login_required  critical endpoint public
- Express: app.post('/api/users/:id/delete', handler)  no authentication middleware (passport.authenticate, requireAuth)
- Spring: .antMatchers("/actuator/**").permitAll()  management/debug endpoints exposed  missing .authenticated()
- Django: view without @login_required or LoginRequiredMixin  DRF permission_classes = [AllowAny]
- Internal APIs, admin panels, password change or payment functions reachable without login  'security by obscurity' hidden URL
- ASP.NET: [AllowAnonymous] on admin controller  missing [Authorize]

Fix for CWE-306: Require authentication for every critical function by default (global auth middleware with explicit exceptions), re-authenticate for sensitive operations, and never rely on hidden URLs.
See: Authentication Cheat Sheet, Authorization Cheat Sheet.

## Common Consequences
[CWE-306: Missing Authentication for Critical Functionality › Common Consequences]

- Scope: Access Control, Other; Impact: Gain Privileges or Assume Identity, Varies by Context. Exposing critical functionality essentially provides an attacker with the privilege level of that functionality. The consequences will depend on the associated functionality, but they can range from reading or modifying sensitive data, accessing administrative or other privileged functionality, or possibly even executing arbitrary code.

## Potential Mitigations
[CWE-306: Missing Authentication for Critical Functionality › Potential Mitigations]

**Phase: Architecture and Design**

Divide the software into anonymous, normal, privileged, and administrative areas. Identify which of these areas require a proven user identity, and use a centralized authentication capability.

Identify all potential communication channels, or other means of interaction with the software, to ensure that all channels are appropriately protected, including those channels that are assumed to be accessible only by authorized parties. Developers sometimes perform authentication at the primary channel, but open up a secondary channel that is assumed to be private. For example, a login mechanism may be listening on one network port, but after successful authentication, it may open up a second port where it waits for the connection, but avoids authentication because it assumes that only the authenticated party will connect to the port.

[CWE-306: Missing Authentication for Critical Functionality › Potential Mitigations]

In general, if the software or protocol allows a single session or user state to persist across multiple connections or channels, authentication and appropriate credential management need to be used throughout.

**Phase: Architecture and Design**

For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values would be submitted to the server.

**Phase: Architecture and Design**

Where possible, avoid implementing custom, "grow-your-own" authentication routines and consider using authentication capabilities as provided by the surrounding framework, operating system, or environment. These capabilities may avoid common weaknesses that are unique to authentication; support automatic auditing and tracking; and make it easier to provide a clear separation between authentication tasks and authorization tasks.

[CWE-306: Missing Authentication for Critical Functionality › Potential Mitigations]

In environments such as the World Wide Web, the line between authentication and authorization is sometimes blurred. If custom authentication routines are required instead of those provided by the server, then these routines must be applied to every single page, since these pages could be requested directly.

**Phase: Architecture and Design** (Strategy: Libraries or Frameworks)

Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid.

For example, consider using libraries with authentication capabilities such as OpenSSL or the ESAPI Authenticator [REF-45].

**Phase: Implementation, System Configuration, Operation**

When storing data in the cloud (e.g., S3 buckets, Azure blobs, Google Cloud Storage, etc.), use the provider's controls to require strong authentication for users who should be allowed to access the data [REF-1297] [REF-1298] [REF-1302].

## Demonstrative Examples
[CWE-306: Missing Authentication for Critical Functionality › Demonstrative Examples]

### Example 1
[CWE-306: Missing Authentication for Critical Functionality › Demonstrative Examples › Example 1]

In the following Java example the method createBankAccount is used to create a BankAccount object for a bank management application.

*Example code (Bad, Java):*

```java
public BankAccount createBankAccount(String accountNumber, String accountType,
String accountName, String accountSSN, double balance) {
    BankAccount account = new BankAccount();
    account.setAccountNumber(accountNumber);
    account.setAccountType(accountType);
    account.setAccountOwnerName(accountName);
    account.setAccountOwnerSSN(accountSSN);
    account.setBalance(balance);

    return account;
}
```

However, there is no authentication mechanism to ensure that the user creating this bank account object has the authority to create new bank accounts. Some authentication mechanisms should be used to verify that the user has the authority to create bank account objects.

[CWE-306: Missing Authentication for Critical Functionality › Demonstrative Examples › Example 1]

The following Java code includes a boolean variable and method for authenticating a user. If the user has not been authenticated then the createBankAccount will not create the bank account object.

*Example code (Good, Java):*

```java
private boolean isUserAuthentic = false;

// authenticate user,

// if user is authenticated then set variable to true

// otherwise set variable to false
public boolean authenticateUser(String username, String password) {
    ...
}

public BankAccount createNewBankAccount(String accountNumber, String accountType,
String accountName, String accountSSN, double balance) {
    BankAccount account = null;

    if (isUserAuthentic) {
        account = new BankAccount();
        account.setAccountNumber(accountNumber);
        account.setAccountType(accountType);
        account.setAccountOwnerName(accountName);
        account.setAccountOwnerSSN(accountSSN);
        account.setBalance(balance);
    }
    return account;
}
```

### Example 2
[CWE-306: Missing Authentication for Critical Functionality › Demonstrative Examples › Example 2]

In 2022, the OT:ICEFALL study examined products by 10 different Operational Technology (OT) vendors. The researchers reported 56 vulnerabilities and said that the products were "insecure by design" [REF-1283]. If exploited, these vulnerabilities often allowed adversaries to change how the products operated, ranging from denial of service to changing the code that the products executed. Since these products were often used in industries such as power, electrical, water, and others, there could even be safety implications.

Multiple vendors did not use any authentication for critical functionality in their OT products.

### Example 3
[CWE-306: Missing Authentication for Critical Functionality › Demonstrative Examples › Example 3]

In 2021, a web site operated by PeopleGIS stored data of US municipalities in Amazon Web Service (AWS) Simple Storage Service (S3) buckets.

*Example code (Bad, Other):*

```other
A security researcher found 86 S3 buckets that could be accessed without authentication (CWE-306) and stored data unencrypted (CWE-312). These buckets exposed over 1000 GB of data and 1.6 million files including physical addresses, phone numbers, tax documents, pictures of driver's license IDs, etc. [REF-1296] [REF-1295]
```

While it was not publicly disclosed how the data was protected after discovery, multiple options could have been considered.

*Example code (Good, Other):*

```other
The sensitive information could have been protected by ensuring that the buckets did not have public read access, e.g., by enabling the s3-account-level-public-access-blocks-periodic rule to Block Public Access. In addition, the data could have been encrypted at rest using the appropriate S3 settings, e.g., by enabling server-side encryption using the s3-bucket-server-side-encryption-enabled setting. Other settings are available to further prevent bucket data from being leaked. [REF-1297]
```

## Related Weaknesses
[CWE-306: Missing Authentication for Critical Functionality › Related Weaknesses]

- ChildOf CWE-287: Improper Authentication

Related OWASP Cheat Sheets: Authentication Cheat Sheet
