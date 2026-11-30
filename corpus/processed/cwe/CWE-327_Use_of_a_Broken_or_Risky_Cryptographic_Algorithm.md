# CWE-327: Use of a Broken or Risky Cryptographic Algorithm
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/327.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Class

## Description
[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Description]

The product uses a broken or risky cryptographic algorithm or protocol.

## Vulnerable Code Patterns
[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Vulnerable Code Patterns]

Typical vulnerable code for CWE-327 (Use of a Broken or Risky Cryptographic Algorithm), curated by this project (not MITRE text):
- Java: Cipher.getInstance("DES")  "DESede"  "AES/ECB/PKCS5Padding"  Cipher.getInstance("AES") defaults to ECB  RC4
- Python: DES.new(key, DES.MODE_ECB)  AES.new(key, AES.MODE_ECB)  MODE_ECB  ARC4  static IV  key = b"hardcodedkey1234"
- Node.js: crypto.createCipher('aes-128-ecb', key)  createCipher (deprecated, no IV)  createCipheriv with fixed IV  'des-ede3'
- Hard-coded/static key: SECRET_KEY = "..." in source  same IV/nonce reused  Math.random() / random.random() for keys or tokens
- C#: DESCryptoServiceProvider  TripleDES  RC2  CipherMode.ECB  PHP: mcrypt_encrypt  openssl_encrypt($d, 'des-ecb', $k)
- TLS: SSLv3, TLSv1.0, verify=False, rejectUnauthorized: false, MD5/SHA1 signatures

[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Vulnerable Code Patterns]

Fix for CWE-327: Use vetted modern algorithms (AES-GCM or ChaCha20-Poly1305 authenticated encryption) with random unique IVs/nonces from a CSPRNG and keys kept in a secrets manager or KMS, never hard-coded.
See: Cryptographic Storage Cheat Sheet, Secrets Management Cheat Sheet.

## Extended Description
[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Extended Description]

Cryptographic algorithms are the methods by which data is scrambled to prevent observation or influence by unauthorized actors. Insecure cryptography can be exploited to expose sensitive information, modify data in unexpected ways, spoof identities of other users or devices, or other impacts.

It is very difficult to produce a secure algorithm, and even high-profile algorithms by accomplished cryptographic experts have been broken. Well-known techniques exist to break or weaken various kinds of cryptography. Accordingly, there are a small number of well-understood and heavily studied algorithms that should be used by most products. Using a non-standard or known-insecure algorithm is dangerous because a determined adversary may be able to break the algorithm and compromise whatever data has been protected.

[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Extended Description]

Since the state of cryptography advances so rapidly, it is common for an algorithm to be considered "unsafe" even if it was once thought to be strong. This can happen when new attacks are discovered, or if computing power increases so much that the cryptographic algorithm no longer provides the amount of protection that was originally thought.

For a number of reasons, this weakness is even more challenging to manage with hardware deployment of cryptographic algorithms as opposed to software implementation. First, if a flaw is discovered with hardware-implemented cryptography, the flaw cannot be fixed in most cases without a recall of the product, because hardware is not easily replaceable like software. Second, because the hardware product is expected to work for years, the adversary's computing power will only increase over time.

## Common Consequences
[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Common Consequences]

- Scope: Confidentiality; Impact: Read Application Data. The confidentiality of sensitive data may be compromised by the use of a broken or risky cryptographic algorithm.
- Scope: Integrity; Impact: Modify Application Data. The integrity of sensitive data may be compromised by the use of a broken or risky cryptographic algorithm.
- Scope: Accountability, Non-Repudiation; Impact: Hide Activities. If the cryptographic algorithm is used to ensure the identity of the source of the data (such as digital signatures), then a broken algorithm will compromise this scheme and the source of the data cannot be proven.

## Potential Mitigations
[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Potential Mitigations]

**Phase: Architecture and Design** (Strategy: Libraries or Frameworks)

When there is a need to store or transmit sensitive data, use strong, up-to-date cryptographic algorithms to encrypt that data. Select a well-vetted algorithm that is currently considered to be strong by experts in the field, and use well-tested implementations. As with all cryptographic mechanisms, the source code should be available for analysis.

For example, US government systems require FIPS 140-2 certification [REF-1192].

Do not develop custom or private cryptographic algorithms. They will likely be exposed to attacks that are well-understood by cryptographers. Reverse engineering techniques are mature. If the algorithm can be compromised if attackers find out how it works, then it is especially weak.

Periodically ensure that the cryptography has not become obsolete. Some older algorithms, once thought to require a billion years of computing time, can now be broken in days or hours. This includes MD4, MD5, SHA1, DES, and other algorithms that were once regarded as strong. [REF-267]

[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Potential Mitigations]

**Phase: Architecture and Design**

Ensure that the design allows one cryptographic algorithm to be replaced with another in the next generation or version. Where possible, use wrappers to make the interfaces uniform. This will make it easier to upgrade to stronger algorithms. With hardware, design the product at the Intellectual Property (IP) level so that one cryptographic algorithm can be replaced with another in the next generation of the hardware product.

Effectiveness: Defense in Depth

**Phase: Architecture and Design**

Carefully manage and protect cryptographic keys (see CWE-320). If the keys can be guessed or stolen, then the strength of the cryptography itself is irrelevant.

**Phase: Architecture and Design** (Strategy: Libraries or Frameworks)

Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid [REF-1482].

[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Potential Mitigations]

Industry-standard implementations will save development time and may be more likely to avoid errors that can occur during implementation of cryptographic algorithms. Consider the ESAPI Encryption feature.

**Phase: Implementation, Architecture and Design**

When using industry-approved techniques, use them correctly. Don't cut corners by skipping resource-intensive steps (CWE-325). These steps are often essential for preventing common attacks.

## Demonstrative Examples
[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Demonstrative Examples]

### Example 1
[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Demonstrative Examples › Example 1]

These code examples use the Data Encryption Standard (DES).

*Example code (Bad, C):*

```c
EVP_des_ecb();
```

*Example code (Bad, Java):*

```java
Cipher des=Cipher.getInstance("DES...");
des.initEncrypt(key2);
```

*Example code (Bad, PHP):*

```php
function encryptPassword($password){
    $iv_size = mcrypt_get_iv_size(MCRYPT_DES, MCRYPT_MODE_ECB);
    $iv = mcrypt_create_iv($iv_size, MCRYPT_RAND);
    $key = "This is a password encryption key";
    $encryptedPassword = mcrypt_encrypt(MCRYPT_DES, $key, $password, MCRYPT_MODE_ECB, $iv);
    return $encryptedPassword;
}
```

Once considered a strong algorithm, DES now regarded as insufficient for many applications. It has been replaced by Advanced Encryption Standard (AES).

### Example 2
[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Demonstrative Examples › Example 2]

Suppose a chip manufacturer decides to implement a hashing scheme for verifying integrity property of certain bitstream, and it chooses to implement a SHA1 hardware accelerator for to implement the scheme.

*Example code (Bad, Other):*

```other
The manufacturer chooses a SHA1 hardware accelerator for to implement the scheme because it already has a working SHA1 Intellectual Property (IP) that the manufacturer had created and used earlier, so this reuse of IP saves design cost.
```

However, SHA1 was theoretically broken in 2005 and practically broken in 2017 at a cost of $110K. This means an attacker with access to cloud-rented computing power will now be able to provide a malicious bitstream with the same hash value, thereby defeating the purpose for which the hash was used.

This issue could have been avoided with better design.

[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Demonstrative Examples › Example 2]

*Example code (Good, Other):*

```other
The manufacturer could have chosen a cryptographic solution that is recommended by the wide security community (including standard-setting bodies like NIST) and is not expected to be broken (or even better, weakened) within the reasonable life expectancy of the hardware product. In this case, the architects could have used SHA-2 or SHA-3, even if it meant that such choice would cost extra.
```

### Example 3
[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Demonstrative Examples › Example 3]

In 2022, the OT:ICEFALL study examined products by 10 different Operational Technology (OT) vendors. The researchers reported 56 vulnerabilities and said that the products were "insecure by design" [REF-1283]. If exploited, these vulnerabilities often allowed adversaries to change how the products operated, ranging from denial of service to changing the code that the products executed. Since these products were often used in industries such as power, electrical, water, and others, there could even be safety implications.

Multiple OT products used weak cryptography.

## Related Weaknesses
[CWE-327: Use of a Broken or Risky Cryptographic Algorithm › Related Weaknesses]

- ChildOf CWE-693: Protection Mechanism Failure
- PeerOf CWE-311: Missing Encryption of Sensitive Data

Related OWASP Cheat Sheets: Cryptographic Storage Cheat Sheet
