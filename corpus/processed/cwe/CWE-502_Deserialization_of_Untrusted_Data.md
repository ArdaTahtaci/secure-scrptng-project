# CWE-502: Deserialization of Untrusted Data
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/502.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base
Also known as: Marshaling/Marshalling, Unmarshaling/Unmarshalling, Pickling, Unpickling, PHP Object Injection

## Description
[CWE-502: Deserialization of Untrusted Data › Description]

The product deserializes untrusted data without sufficiently ensuring that the resulting data will be valid.

## Vulnerable Code Patterns
[CWE-502: Deserialization of Untrusted Data › Vulnerable Code Patterns]

Typical vulnerable code for CWE-502 (Deserialization of Untrusted Data), curated by this project (not MITRE text):
- Python: pickle.loads(request.data)  pickle.loads  pickle.load  yaml.load(data)  yaml.load without SafeLoader  marshal.loads  jsonpickle.decode
- Java: new ObjectInputStream(request.getInputStream()).readObject()  ObjectInputStream.readObject  XMLDecoder  XStream.fromXML
- PHP: unserialize($_COOKIE['data'])  unserialize  phar:// wrapper
- C#/.NET: BinaryFormatter.Deserialize(stream)  BinaryFormatter  NetDataContractSerializer  Json.NET TypeNameHandling.All
- Node.js: node-serialize unserialize(req.cookies.profile)  serialize-javascript eval  funcster
- Jackson enableDefaultTyping()  @JsonTypeInfo(use = Id.CLASS)

Fix for CWE-502: Do not deserialize untrusted data with native object serializers; use data-only formats like JSON with schema validation (yaml.safe_load), and if native deserialization is unavoidable, sign/integrity-check the data and enforce strict class allowlists (e.g. ObjectInputFilter).
See: Deserialization Cheat Sheet.

## Common Consequences
[CWE-502: Deserialization of Untrusted Data › Common Consequences]

- Scope: Integrity; Impact: Modify Application Data, Unexpected State. Attackers can modify unexpected objects or data that was assumed to be safe from modification. Deserialized data or code could be modified without using the provided accessor functions, or unexpected functions could be invoked.
- Scope: Availability; Impact: DoS: Resource Consumption (CPU). If a function is making an assumption on when to terminate, based on a sentry in a string, it could easily never terminate.
- Scope: Other; Impact: Varies by Context. The consequences can vary widely, because it depends on which objects or methods are being deserialized, and how they are used. Making an assumption that the code in the deserialized object is valid is dangerous and can enable exploitation. One example is attackers using gadget chains to perform unauthorized actions, such as generating a shell.

## Potential Mitigations
[CWE-502: Deserialization of Untrusted Data › Potential Mitigations]

**Phase: Architecture and Design, Implementation**

If available, use the signing/sealing features of the programming language to assure that deserialized data has not been tainted. For example, a hash-based message authentication code (HMAC) could be used to ensure that data has not been modified.

**Phase: Implementation**

When deserializing data, populate a new object rather than just deserializing. The result is that the data flows through safe input validation and that the functions are safe.

**Phase: Implementation**

Explicitly define a final object() to prevent deserialization.

**Phase: Architecture and Design, Implementation**

Make fields transient to protect them from deserialization.

An attempt to serialize and then deserialize a class containing transient fields will result in NULLs where the transient data should be. This is an excellent way to prevent time, environment-based, or sensitive variables from being carried over and used improperly.

[CWE-502: Deserialization of Untrusted Data › Potential Mitigations]

**Phase: Implementation**

Avoid having unnecessary types or gadgets (a sequence of instances and method invocations that can self-execute during the deserialization process, often found in libraries) available that can be leveraged for malicious ends. This limits the potential for unintended or unauthorized types and gadgets to be leveraged by the attacker. Add only acceptable classes to an allowlist. Note: new gadgets are constantly being discovered, so this alone is not a sufficient mitigation.

**Phase: Architecture and Design, Implementation**

Employ cryptography of the data or code for protection. However, it's important to note that it would still be client-side security. This is risky because if the client is compromised then the security implemented on the client (the cryptography) can be bypassed.

**Phase: Operation** (Strategy: Firewall)

Use an application firewall that can detect attacks against this weakness. It can be beneficial in cases in which the code cannot be fixed (because it is controlled by a third party), as an emergency prevention measure while more comprehensive software assurance measures are applied, or to provide defense in depth [REF-1481].

[CWE-502: Deserialization of Untrusted Data › Potential Mitigations]

Effectiveness: Moderate

## Demonstrative Examples
[CWE-502: Deserialization of Untrusted Data › Demonstrative Examples]

### Example 1
[CWE-502: Deserialization of Untrusted Data › Demonstrative Examples › Example 1]

This code snippet deserializes an object from a file and uses it as a UI button:

*Example code (Bad, Java):*

```java
try {
    File file = new File("object.obj");
    ObjectInputStream in = new ObjectInputStream(new FileInputStream(file));
    javax.swing.JButton button = (javax.swing.JButton) in.readObject();
    in.close();
}
```

This code does not attempt to verify the source or contents of the file before deserializing it. An attacker may be able to replace the intended file with a file that contains arbitrary malicious code which will be executed when the button is pressed.

To mitigate this, explicitly define final readObject() to prevent deserialization. An example of this is:

*Example code (Good, Java):*

```java
private final void readObject(ObjectInputStream in) throws java.io.IOException {
throw new java.io.IOException("Cannot be deserialized"); }
```

### Example 2
[CWE-502: Deserialization of Untrusted Data › Demonstrative Examples › Example 2]

In Python, the Pickle library handles the serialization and deserialization processes. In this example derived from [REF-467], the code receives and parses data, and afterwards tries to authenticate a user based on validating a token.

*Example code (Bad, Python):*

```python
try {
    class ExampleProtocol(protocol.Protocol):
    def dataReceived(self, data):

    # Code that would be here would parse the incoming data
    # After receiving headers, call confirmAuth() to authenticate

    def confirmAuth(self, headers):
    try:
    token = cPickle.loads(base64.b64decode(headers['AuthToken']))
    if not check_hmac(token['signature'], token['data'], getSecretKey()):
    raise AuthFail
    self.secure_data = token['data']
    except:
    raise AuthFail
}
```

Unfortunately, the code does not verify that the incoming data is legitimate. An attacker can construct a illegitimate, serialized object "AuthToken" that instantiates one of Python's subprocesses to execute arbitrary commands. For instance,the attacker could construct a pickle that leverages Python's subprocess module, which spawns new processes and includes a number of arguments for various uses. Since Pickle allows objects to define the process for how they should be unpickled, the attacker can direct the unpickle process to call Popen in the subprocess module and execute /bin/sh.

## Related Weaknesses
[CWE-502: Deserialization of Untrusted Data › Related Weaknesses]

- ChildOf CWE-913: Improper Control of Dynamically-Managed Code Resources
- PeerOf CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes

Related OWASP Cheat Sheets: Deserialization Cheat Sheet
