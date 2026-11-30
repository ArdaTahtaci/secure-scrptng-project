# CWE-122: Heap-based Buffer Overflow
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/122.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Variant
Also known as: Heap Overflow, Heap Buffer Overflow

## Description
[CWE-122: Heap-based Buffer Overflow › Description]

The product writes past the end of a buffer that was allocated on the heap.

## Vulnerable Code Patterns
[CWE-122: Heap-based Buffer Overflow › Vulnerable Code Patterns]

Typical vulnerable code for CWE-122 (Heap-based Buffer Overflow), curated by this project (not MITRE text):
- C: char *p = malloc(len); strcpy(p, input);  malloc  strcpy  len < strlen(input)
- C: p = malloc(strlen(s)); strcpy(p, s);  missing +1 for null terminator
- C: buf = malloc(count * size)  integer overflow in size calculation  no check
- C: memcpy(heap_buf, src, user_len)  memcpy  realloc without updating size
- C++: new char[n] then strcpy/memcpy beyond n  vector[i] without bounds  std::copy past end

Fix for CWE-122: Compute allocation sizes with overflow checks (e.g. calloc or checked multiplication), allocate room for the terminator, bound every copy to the allocated size, and prefer std::vector/std::string with .at() or safe languages.

## Common Consequences
[CWE-122: Heap-based Buffer Overflow › Common Consequences]

- Scope: Availability; Impact: DoS: Crash, Exit, or Restart, DoS: Resource Consumption (CPU), DoS: Resource Consumption (Memory). Buffer overflows generally lead to crashes. Other attacks leading to lack of availability are possible, including putting the program into an infinite loop.
- Scope: Integrity, Confidentiality, Availability, Access Control; Impact: Execute Unauthorized Code or Commands, Bypass Protection Mechanism, Modify Memory. Buffer overflows often can be used to execute arbitrary code, which is usually outside the scope of a program's implicit security policy. Besides important user data, heap-based overflows can be used to overwrite function pointers that may be living in memory, pointing it to the attacker's code. Even in applications that do not explicitly use function pointers, the run-time will usually leave many in memory. For example, object methods in C++ are generally implemented using function pointers. Even in C programs, there is often a global offset table used by the underlying runtime.
- Scope: Integrity, Confidentiality, Availability, Access Control, Other; Impact: Execute Unauthorized Code or Commands, Bypass Protection Mechanism, Other. When the consequence is arbitrary code execution, this can often be used to subvert any other security service.

## Potential Mitigations
[CWE-122: Heap-based Buffer Overflow › Potential Mitigations]

**Phase: General**

Pre-design: Use a language or compiler that performs automatic bounds checking.

**Phase: Architecture and Design**

Use an abstraction library to abstract away risky APIs. Not a complete solution.

**Phase: Operation, Build and Compilation** (Strategy: Environment Hardening)

Use automatic buffer overflow detection mechanisms that are offered by certain compilers or compiler extensions. Examples include: the Microsoft Visual Studio /GS flag, Fedora/Red Hat FORTIFY_SOURCE GCC flag, StackGuard, and ProPolice, which provide various mechanisms including canary-based detection and range/index checking.

D3-SFCV (Stack Frame Canary Validation) from D3FEND [REF-1334] discusses canary-based detection in detail.

Effectiveness: Defense in Depth

**Phase: Operation, Build and Compilation** (Strategy: Environment Hardening)

[CWE-122: Heap-based Buffer Overflow › Potential Mitigations]

Run or compile the software using features or extensions that randomly arrange the positions of a program's executable and libraries in memory. Because this makes the addresses unpredictable, it can prevent an attacker from reliably jumping to exploitable code.

Examples include Address Space Layout Randomization (ASLR) [REF-58] [REF-60] and Position-Independent Executables (PIE) [REF-64]. Imported modules may be similarly realigned if their default memory addresses conflict with other modules, in a process known as "rebasing" (for Windows) and "prelinking" (for Linux) [REF-1332] using randomly generated addresses. ASLR for libraries cannot be used in conjunction with prelink since it would require relocating the libraries at run-time, defeating the whole purpose of prelinking.

For more information on these techniques see D3-SAOR (Segment Address Offset Randomization) from D3FEND [REF-1335].

[CWE-122: Heap-based Buffer Overflow › Potential Mitigations]

Effectiveness: Defense in Depth

**Phase: Implementation**

Implement and perform bounds checking on input.

**Phase: Implementation** (Strategy: Libraries or Frameworks)

Do not use dangerous functions such as gets. Look for their safe equivalent, which checks for the boundary.

**Phase: Operation**

Use OS-level preventative functionality. This is not a complete solution, but it provides some defense in depth.

## Demonstrative Examples
[CWE-122: Heap-based Buffer Overflow › Demonstrative Examples]

### Example 1
[CWE-122: Heap-based Buffer Overflow › Demonstrative Examples › Example 1]

While buffer overflow examples can be rather complex, it is possible to have very simple, yet still exploitable, heap-based buffer overflows:

*Example code (Bad, C):*

```c
#define BUFSIZE 256
int main(int argc, char **argv) {
    char *buf;
    buf = (char *)malloc(sizeof(char)*BUFSIZE);
    strcpy(buf, argv[1]);
}
```

The buffer is allocated heap memory with a fixed size, but there is no guarantee the string in argv[1] will not exceed this size and cause an overflow.

### Example 2
[CWE-122: Heap-based Buffer Overflow › Demonstrative Examples › Example 2]

This example applies an encoding procedure to an input string and stores it into a buffer.

*Example code (Bad, C):*

```c
char * copy_input(char *user_supplied_string){
    int i, dst_index;
    char *dst_buf = (char*)malloc(4*sizeof(char) * MAX_SIZE);
    if ( MAX_SIZE <= strlen(user_supplied_string) ){
        die("user string too long, die evil hacker!");
    }
    dst_index = 0;
    for ( i = 0; i < strlen(user_supplied_string); i++ ){
        if( '&' == user_supplied_string[i] ){
            dst_buf[dst_index++] = '&';
            dst_buf[dst_index++] = 'a';
            dst_buf[dst_index++] = 'm';
            dst_buf[dst_index++] = 'p';
            dst_buf[dst_index++] = ';';
        }
        else if ('<' == user_supplied_string[i] ){

            /* encode to &lt; */
        }
        else dst_buf[dst_index++] = user_supplied_string[i];
    }
    return dst_buf;
}
```

[CWE-122: Heap-based Buffer Overflow › Demonstrative Examples › Example 2]

The programmer attempts to encode the ampersand character in the user-controlled string, however the length of the string is validated before the encoding procedure is applied. Furthermore, the programmer assumes encoding expansion will only expand a given character by a factor of 4, while the encoding of the ampersand expands by 5. As a result, when the encoding procedure expands the string it is possible to overflow the destination buffer if the attacker provides a string of many ampersands.

## Related Weaknesses
[CWE-122: Heap-based Buffer Overflow › Related Weaknesses]

- ChildOf CWE-788: Access of Memory Location After End of Buffer
- ChildOf CWE-787: Out-of-bounds Write
