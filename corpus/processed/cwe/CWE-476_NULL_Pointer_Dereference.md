# CWE-476: NULL Pointer Dereference
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/476.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base
Also known as: NPD, null deref, NPE, nil pointer dereference

## Description
[CWE-476: NULL Pointer Dereference › Description]

The product dereferences a pointer that it expects to be valid but is NULL.

## Vulnerable Code Patterns
[CWE-476: NULL Pointer Dereference › Vulnerable Code Patterns]

Typical vulnerable code for CWE-476 (NULL Pointer Dereference), curated by this project (not MITRE text):
- C: char *p = malloc(n); strcpy(p, s);  unchecked malloc return  malloc  calloc  realloc
- C: FILE *f = fopen(path, "r"); fgets(buf, n, f);  fopen  no if (f == NULL) check
- C: struct s *e = find(key); e->value  lookup function may return NULL  getenv() result used directly
- C++: obj->method() after dynamic_cast  ptr = nullptr then deref
- Java: map.get(key).toString()  NullPointerException  Go: nil pointer dereference on err != nil ignored  C#: NullReferenceException

Fix for CWE-476: Check every pointer returned by allocation, lookup and I/O functions (malloc, fopen, getenv) for NULL before use and handle the error path; in C++ prefer references and smart pointers, and in other languages use Optional/nullable checks.

## Common Consequences
[CWE-476: NULL Pointer Dereference › Common Consequences]

- Scope: Availability; Impact: DoS: Crash, Exit, or Restart. NULL pointer dereferences usually result in the failure of the process unless exception handling (on some platforms) is available and implemented. Even when exception handling is being used, it can still be very difficult to return the software to a safe state of operation.
- Scope: Integrity, Confidentiality; Impact: Execute Unauthorized Code or Commands, Read Memory, Modify Memory. In rare circumstances, when NULL is equivalent to the 0x0 memory address and privileged code can access it, then writing or reading memory is possible, which may lead to code execution.

## Potential Mitigations
[CWE-476: NULL Pointer Dereference › Potential Mitigations]

**Phase: Implementation**

For any pointers that could have been modified or provided from a function that can return NULL, check the pointer for NULL before use. When working with a multithreaded or otherwise asynchronous environment, ensure that proper locking APIs are used to lock before the check, and unlock when it has finished [REF-1484].

**Phase: Requirements**

Select a programming language that is not susceptible to these issues.

**Phase: Implementation**

Check the results of all functions that return a value and verify that the value is non-null before acting upon it.

Effectiveness: Moderate

**Phase: Architecture and Design**

Identify all variables and data stores that receive information from external sources, and apply input validation to make sure that they are only initialized to expected values.

**Phase: Implementation**

[CWE-476: NULL Pointer Dereference › Potential Mitigations]

Explicitly initialize all variables and other data stores, either during declaration or just before the first usage.

## Demonstrative Examples
[CWE-476: NULL Pointer Dereference › Demonstrative Examples]

### Example 1
[CWE-476: NULL Pointer Dereference › Demonstrative Examples › Example 1]

This example takes an IP address from a user, verifies that it is well formed and then looks up the hostname and copies it into a buffer.

*Example code (Bad, C):*

```c
void host_lookup(char *user_supplied_addr){
    struct hostent *hp;
    in_addr_t *addr;
    char hostname[64];
    in_addr_t inet_addr(const char *cp);

    /*routine that ensures user_supplied_addr is in the right format for conversion */

    validate_addr_form(user_supplied_addr);
    addr = inet_addr(user_supplied_addr);
    hp = gethostbyaddr( addr, sizeof(struct in_addr), AF_INET);
    strcpy(hostname, hp->h_name);
}
```

If an attacker provides an address that appears to be well-formed, but the address does not resolve to a hostname, then the call to gethostbyaddr() will return NULL. Since the code does not check the return value from gethostbyaddr (CWE-252), a NULL pointer dereference (CWE-476) would then occur in the call to strcpy().

[CWE-476: NULL Pointer Dereference › Demonstrative Examples › Example 1]

Note that this code is also vulnerable to a buffer overflow (CWE-119).

### Example 2
[CWE-476: NULL Pointer Dereference › Demonstrative Examples › Example 2]

In the following code, the programmer assumes that the system always has a property named "cmd" defined. If an attacker can control the program's environment so that "cmd" is not defined, the program throws a NULL pointer exception when it attempts to call the trim() method.

*Example code (Bad, Java):*

```java
String cmd = System.getProperty("cmd");
cmd = cmd.trim();
```

### Example 3
[CWE-476: NULL Pointer Dereference › Demonstrative Examples › Example 3]

This Android application has registered to handle a URL when sent an intent:

*Example code (Bad, Java):*

```java
...
IntentFilter filter = new IntentFilter("com.example.URLHandler.openURL");
MyReceiver receiver = new MyReceiver();
registerReceiver(receiver, filter);
...

public class UrlHandlerReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if("com.example.URLHandler.openURL".equals(intent.getAction())) {
            String URL = intent.getStringExtra("URLToOpen");
            int length = URL.length();

        ...
        }
    }
}
```

The application assumes the URL will always be included in the intent. When the URL is not present, the call to getStringExtra() will return null, thus causing a null pointer exception when length() is called.

### Example 4
[CWE-476: NULL Pointer Dereference › Demonstrative Examples › Example 4]

Consider the following example of a typical client server exchange. The HandleRequest function is intended to perform a request and use a defer to close the connection whenever the function returns.

*Example code (Bad, Go):*

```go
func HandleRequest(client http.Client, request *http.Request) (*http.Response, error) {
                            response, err := client.Do(request)
                            defer response.Body.Close()
                            if err != nil {
                                      return nil, err
                            }
    ...
                     }
```

If a user supplies a malformed request or violates the client policy, the Do method can return a nil response and a non-nil err.

This HandleRequest Function evaluates the close before checking the error. A deferred call's arguments are evaluated immediately, so the defer statement panics due to a nil response.

## Related Weaknesses
[CWE-476: NULL Pointer Dereference › Related Weaknesses]

- ChildOf CWE-710: Improper Adherence to Coding Standards
- ChildOf CWE-754: Improper Check for Unusual or Exceptional Conditions
