# CWE-121: Stack-based Buffer Overflow
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/121.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Variant
Also known as: Stack Overflow, Stack Buffer Overflow

## Description
[CWE-121: Stack-based Buffer Overflow › Description]

The product writes past the end of a buffer that was allocated on the stack.

## Vulnerable Code Patterns
[CWE-121: Stack-based Buffer Overflow › Vulnerable Code Patterns]

Typical vulnerable code for CWE-121 (Stack-based Buffer Overflow), curated by this project (not MITRE text):
- C: void f(char *in) { char buf[16]; strcpy(buf, in); }  strcpy  local array overflow
- C: char line[128]; gets(line);  gets  scanf("%s", line)
- C: sprintf(buf, "%s/%s", dir, file)  sprintf  strcat(buf, input)
- C: memcpy(local, packet->data, packet->len)  memcpy with untrusted length
- C: buf[i] = c; in loop while (i <= sizeof(buf))  off-by-one  alloca(user_size)  variable-length array char a[n]

Fix for CWE-121: Validate lengths against the stack buffer size, use bounded APIs (snprintf, fgets, strlcpy) or std::string, avoid alloca/VLAs with untrusted sizes, and enable stack canaries (-fstack-protector-strong), ASLR and DEP.

## Common Consequences
[CWE-121: Stack-based Buffer Overflow › Common Consequences]

- Scope: Availability; Impact: Modify Memory, DoS: Crash, Exit, or Restart, DoS: Resource Consumption (CPU), DoS: Resource Consumption (Memory). Buffer overflows generally lead to crashes. Other attacks leading to lack of availability are possible, including putting the program into an infinite loop.
- Scope: Integrity, Confidentiality, Availability, Access Control; Impact: Modify Memory, Execute Unauthorized Code or Commands, Bypass Protection Mechanism. Buffer overflows often can be used to execute arbitrary code, which is usually outside the scope of a program's implicit security policy.
- Scope: Integrity, Confidentiality, Availability, Access Control, Other; Impact: Modify Memory, Execute Unauthorized Code or Commands, Bypass Protection Mechanism, Other. When the consequence is arbitrary code execution, this can often be used to subvert any other security service.

## Potential Mitigations
[CWE-121: Stack-based Buffer Overflow › Potential Mitigations]

**Phase: Operation, Build and Compilation** (Strategy: Environment Hardening)

Use automatic buffer overflow detection mechanisms that are offered by certain compilers or compiler extensions. Examples include: the Microsoft Visual Studio /GS flag, Fedora/Red Hat FORTIFY_SOURCE GCC flag, StackGuard, and ProPolice, which provide various mechanisms including canary-based detection and range/index checking.

D3-SFCV (Stack Frame Canary Validation) from D3FEND [REF-1334] discusses canary-based detection in detail.

Effectiveness: Defense in Depth

**Phase: Architecture and Design**

Use an abstraction library to abstract away risky APIs. Not a complete solution.

**Phase: Implementation**

Implement and perform bounds checking on input.

**Phase: Implementation**

Do not use dangerous functions such as gets. Use safer, equivalent functions which check for boundary errors.

[CWE-121: Stack-based Buffer Overflow › Potential Mitigations]

**Phase: Operation, Build and Compilation** (Strategy: Environment Hardening)

Run or compile the software using features or extensions that randomly arrange the positions of a program's executable and libraries in memory. Because this makes the addresses unpredictable, it can prevent an attacker from reliably jumping to exploitable code.

Examples include Address Space Layout Randomization (ASLR) [REF-58] [REF-60] and Position-Independent Executables (PIE) [REF-64]. Imported modules may be similarly realigned if their default memory addresses conflict with other modules, in a process known as "rebasing" (for Windows) and "prelinking" (for Linux) [REF-1332] using randomly generated addresses. ASLR for libraries cannot be used in conjunction with prelink since it would require relocating the libraries at run-time, defeating the whole purpose of prelinking.

For more information on these techniques see D3-SAOR (Segment Address Offset Randomization) from D3FEND [REF-1335].

[CWE-121: Stack-based Buffer Overflow › Potential Mitigations]

Effectiveness: Defense in Depth

## Demonstrative Examples
[CWE-121: Stack-based Buffer Overflow › Demonstrative Examples]

### Example 1
[CWE-121: Stack-based Buffer Overflow › Demonstrative Examples › Example 1]

While buffer overflow examples can be rather complex, it is possible to have very simple, yet still exploitable, stack-based buffer overflows:

*Example code (Bad, C):*

```c
#define BUFSIZE 256
int main(int argc, char **argv) {
    char buf[BUFSIZE];
    strcpy(buf, argv[1]);
}
```

The buffer size is fixed, but there is no guarantee the string in argv[1] will not exceed this size and cause an overflow.

### Example 2
[CWE-121: Stack-based Buffer Overflow › Demonstrative Examples › Example 2]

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

This function allocates a buffer of 64 bytes to store the hostname, however there is no guarantee that the hostname will not be larger than 64 bytes. If an attacker specifies an address which resolves to a very large hostname, then the function may overwrite sensitive data or even relinquish control flow to the attacker.

[CWE-121: Stack-based Buffer Overflow › Demonstrative Examples › Example 2]

Note that this example also contains an unchecked return value (CWE-252) that can lead to a NULL pointer dereference (CWE-476).

## Related Weaknesses
[CWE-121: Stack-based Buffer Overflow › Related Weaknesses]

- ChildOf CWE-788: Access of Memory Location After End of Buffer
- ChildOf CWE-787: Out-of-bounds Write
