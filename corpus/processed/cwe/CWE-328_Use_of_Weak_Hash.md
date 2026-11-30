# CWE-328: Use of Weak Hash
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/328.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base

## Description
[CWE-328: Use of Weak Hash › Description]

The product uses an algorithm that produces a digest (output value) that does not meet security expectations for a hash function that allows an adversary to reasonably determine the original input (preimage attack), find another input that can produce the same hash (2nd preimage attack), or find multiple inputs that evaluate to the same hash (birthday attack).

## Vulnerable Code Patterns
[CWE-328: Use of Weak Hash › Vulnerable Code Patterns]

Typical vulnerable code for CWE-328 (Use of Weak Hash), curated by this project (not MITRE text):
- Python: hashlib.md5(password.encode()).hexdigest()  hashlib.md5  hashlib.sha1  for passwords or integrity
- Node.js: crypto.createHash('md5').update(password)  createHash('sha1')  md5 npm package
- Java: MessageDigest.getInstance("MD5")  MessageDigest.getInstance("SHA-1")  DigestUtils.md5Hex
- PHP: md5($_POST['password'])  sha1($password)  md5  sha1  crc32 for tokens
- C#: MD5.Create()  SHA1.Create()  MD5CryptoServiceProvider  Go: md5.Sum(data)  sha1.New()
- MD5/SHA1 used for signatures, certificates, file integrity, or unsalted password hashes

Fix for CWE-328: Use SHA-256 or stronger (SHA-2/SHA-3) for integrity and HMAC-SHA256 for message authentication; for passwords use a dedicated slow password hash (Argon2id, scrypt, bcrypt or PBKDF2) instead of any general-purpose hash.
See: Password Storage Cheat Sheet, Cryptographic Storage Cheat Sheet.

## Extended Description
[CWE-328: Use of Weak Hash › Extended Description]

A hash function is defined as an algorithm that maps arbitrarily sized data into a fixed-sized digest (output) such that the following properties hold:

1. The algorithm is not invertible (also called "one-way" or "not reversible")
2. The algorithm is deterministic; the same input produces the same digest every time

Building on this definition, a cryptographic hash function must also ensure that a malicious actor cannot leverage the hash function to have a reasonable chance of success at determining any of the following:

1. the original input (preimage attack), given only the digest
2. another input that can produce the same digest (2nd preimage attack), given the original input
3. a set of two or more inputs that evaluate to the same digest (birthday attack), given the actor can arbitrarily choose the inputs to be hashed and can do so a reasonable amount of times

[CWE-328: Use of Weak Hash › Extended Description]

What is regarded as "reasonable" varies by context and threat model, but in general, "reasonable" could cover any attack that is more efficient than brute force (i.e., on average, attempting half of all possible combinations). Note that some attacks might be more efficient than brute force but are still not regarded as achievable in the real world.

Any algorithm that does not meet the above conditions will generally be considered weak for general use in hashing.

In addition to algorithmic weaknesses, a hash function can be made weak by using the hash in a security context that breaks its security guarantees. For example, using a hash function without a salt for storing passwords (that are sufficiently short) could enable an adversary to create a "rainbow table" [REF-637] to recover the password under certain conditions; this attack works against such hash functions as MD5, SHA-1, and SHA-2.

## Common Consequences
[CWE-328: Use of Weak Hash › Common Consequences]

- Scope: Access Control; Impact: Bypass Protection Mechanism

## Potential Mitigations
[CWE-328: Use of Weak Hash › Potential Mitigations]

**Phase: Architecture and Design**

Use an adaptive hash function that can be configured to change the amount of computational effort needed to compute the hash, such as the number of iterations ("stretching") or the amount of memory required. Some hash functions perform salting automatically. These functions can significantly increase the overhead for a brute force attack compared to intentionally-fast functions such as MD5. For example, rainbow table attacks can become infeasible due to the high computing overhead. Finally, since computing power gets faster and cheaper over time, the technique can be reconfigured to increase the workload without forcing an entire replacement of the algorithm in use.

Some hash functions that have one or more of these desired properties include bcrypt [REF-291], scrypt [REF-292], and PBKDF2 [REF-293]. While there is active debate about which of these is the most effective, they are all stronger than using salts with hash functions with very little computing overhead.

[CWE-328: Use of Weak Hash › Potential Mitigations]

Note that using these functions can have an impact on performance, so they require special consideration to avoid denial-of-service attacks. However, their configurability provides finer control over how much CPU and memory is used, so it could be adjusted to suit the environment's needs.

Effectiveness: High

## Demonstrative Examples
[CWE-328: Use of Weak Hash › Demonstrative Examples]

### Example 1
[CWE-328: Use of Weak Hash › Demonstrative Examples › Example 1]

In both of these examples, a user is logged in if their given password matches a stored password:

*Example code (Bad, C):*

```c
unsigned char *check_passwd(char *plaintext) {
    ctext = simple_digest("sha1",plaintext,strlen(plaintext), ... );
    //Login if hash matches stored hash
    if (equal(ctext, secret_password())) {
        login_user();
    }
}
```

*Example code (Bad, Java):*

```java
String plainText = new String(plainTextIn);
MessageDigest encer = MessageDigest.getInstance("SHA");
encer.update(plainTextIn);
byte[] digest = password.digest();
//Login if hash matches stored hash
if (equal(digest,secret_password())) {
    login_user();
}
```

This code relies exclusively on a password mechanism (CWE-309) using only one factor of authentication (CWE-308). If an attacker can steal or guess a user's password, they are given full access to their account. Note this code also uses SHA-1, which is a weak hash (CWE-328). It also does not use a salt (CWE-759).

### Example 2
[CWE-328: Use of Weak Hash › Demonstrative Examples › Example 2]

In 2022, the OT:ICEFALL study examined products by 10 different Operational Technology (OT) vendors. The researchers reported 56 vulnerabilities and said that the products were "insecure by design" [REF-1283]. If exploited, these vulnerabilities often allowed adversaries to change how the products operated, ranging from denial of service to changing the code that the products executed. Since these products were often used in industries such as power, electrical, water, and others, there could even be safety implications.

At least one OT product used weak hashes.

### Example 3
[CWE-328: Use of Weak Hash › Demonstrative Examples › Example 3]

The example code below is taken from the JTAG access control mechanism of the Hack@DAC'21 buggy OpenPiton SoC [REF-1360]. Access to JTAG allows users to access sensitive information in the system. Hence, access to JTAG is controlled using cryptographic authentication of the users. In this example (see the vulnerable code source), the password checker uses HMAC-SHA256 for authentication. It takes a 512-bit secret message from the user, hashes it using HMAC, and compares its output with the expected output to determine the authenticity of the user.

*Example code (Bad, SystemVerilog):*

```systemverilog
               ...
logic [31:0] data_d, data_q
logic [512-1:0] pass_data;
               ...
                      Write: begin
                             ...
                                    if (pass_mode) begin
                pass_data = { {60{8'h00}}, data_d};
                                           state_d = PassChk;
                                           pass_mode = 1'b0;
                                    ...
                      end
               ...
```

[CWE-328: Use of Weak Hash › Demonstrative Examples › Example 3]

The vulnerable code shows an incorrect implementation of the HMAC authentication where it only uses the least significant 32 bits of the secret message for the authentication (the remaining 480 bits are hard coded as zeros). As a result, the system is susceptible to brute-force attacks where the attacker only needs to determine 32 bits of the secret message instead of 512 bits, weakening the cryptographic protocol.

To mitigate, remove the zero padding and use all 512 bits of the secret message for HMAC authentication [REF-1361].

*Example code (Good, SystemVerilog):*

```systemverilog
               ...
logic [512-1:0] data_d, data_q
               logic [512-1:0] pass_data;
               ...
                      Write: begin
                             ...
                                    if (pass_mode) begin
                pass_data = data_d;
                                           state_d = PassChk;
                                           pass_mode = 1'b0;
                                    ...
                      end
               ...
```

## Related Weaknesses
[CWE-328: Use of Weak Hash › Related Weaknesses]

- ChildOf CWE-326: Inadequate Encryption Strength
- ChildOf CWE-327: Use of a Broken or Risky Cryptographic Algorithm

Related OWASP Cheat Sheets: Cryptographic Storage Cheat Sheet, Password Storage Cheat Sheet
