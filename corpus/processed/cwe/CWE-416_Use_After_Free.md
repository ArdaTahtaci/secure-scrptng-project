# CWE-416: Use After Free
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/416.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Variant
Also known as: Dangling pointer, UAF, Use-After-Free

## Description
[CWE-416: Use After Free › Description]

The product reuses or references memory after it has been freed. At some point afterward, the memory may be allocated again and saved in another pointer, while the original pointer references a location somewhere within the new allocation. Any operations using the original pointer are no longer valid because the memory "belongs" to the code that operates on the new pointer.

## Vulnerable Code Patterns
[CWE-416: Use After Free › Vulnerable Code Patterns]

Typical vulnerable code for CWE-416 (Use After Free), curated by this project (not MITRE text):
- C: free(ptr); ... ptr->field = x;  free then use  dangling pointer
- C: free(buf); free(buf);  double free  free without ptr = NULL
- C: char *p = obj->name; free(obj); printf("%s", p);  pointer to freed memory
- C++: delete obj; obj->method();  delete then use  returning reference/pointer to local or temporary
- C++: iterator invalidated after vec.push_back() or erase()  std::string::c_str() of destroyed string  callbacks on freed objects

Fix for CWE-416: Set pointers to NULL after free, give each allocation a single clear owner, and in C++ use RAII smart pointers (std::unique_ptr, std::shared_ptr) and containers; detect with AddressSanitizer.

## Common Consequences
[CWE-416: Use After Free › Common Consequences]

- Scope: Integrity; Impact: Modify Memory. The use of previously freed memory may corrupt valid data, if the memory area in question has been allocated and used properly elsewhere.
- Scope: Availability; Impact: DoS: Crash, Exit, or Restart. If chunk consolidation occurs after the use of previously freed data, the process may crash when invalid data is used as chunk information.
- Scope: Confidentiality; Impact: Read Memory. Read operations on freed memory can sometimes leak sensitive information instead of causing a crash
- Scope: Integrity, Confidentiality, Availability; Impact: Execute Unauthorized Code or Commands. If malicious data is entered before chunk consolidation can take place, it may be possible to take advantage of a write-what-where primitive to execute arbitrary code. If the newly allocated data happens to hold a class, in C++ for example, various function pointers may be scattered within the heap data. If one of these function pointers is overwritten with an address to valid shellcode, execution of arbitrary code can be achieved.

## Potential Mitigations
[CWE-416: Use After Free › Potential Mitigations]

**Phase: Architecture and Design** (Strategy: Language Selection)

Choose a language that provides automatic memory management.

**Phase: Implementation** (Strategy: Attack Surface Reduction)

When freeing pointers, be sure to set them to NULL once they are freed. However, the utilization of multiple or complex data structures may lower the usefulness of this strategy.

Effectiveness: Defense in Depth

## Demonstrative Examples
[CWE-416: Use After Free › Demonstrative Examples]

### Example 1
[CWE-416: Use After Free › Demonstrative Examples › Example 1]

The following example demonstrates the weakness.

*Example code (Bad, C):*

```c
#include <stdio.h>
#include <unistd.h>
#define BUFSIZER1 512
#define BUFSIZER2 ((BUFSIZER1/2) - 8)
int main(int argc, char **argv) {
    char *buf1R1;
    char *buf2R1;
    char *buf2R2;
    char *buf3R2;
    buf1R1 = (char *) malloc(BUFSIZER1);
    buf2R1 = (char *) malloc(BUFSIZER1);
    free(buf2R1);
    buf2R2 = (char *) malloc(BUFSIZER2);
    buf3R2 = (char *) malloc(BUFSIZER2);
    strncpy(buf2R1, argv[1], BUFSIZER1-1);
    free(buf1R1);
    free(buf2R2);
    free(buf3R2);
}
```

### Example 2
[CWE-416: Use After Free › Demonstrative Examples › Example 2]

The following code illustrates a use after free error:

*Example code (Bad, C):*

```c
char* ptr = (char*)malloc (SIZE);
if (err) {
    abrt = 1;
    free(ptr);
}
...
if (abrt) {
    logError("operation aborted before commit", ptr);
}
```

When an error occurs, the pointer is immediately freed. However, this pointer is later incorrectly used in the logError function.

## Related Weaknesses
[CWE-416: Use After Free › Related Weaknesses]

- ChildOf CWE-825: Expired Pointer Dereference
- ChildOf CWE-672: Operation on a Resource after Expiration or Release
- CanPrecede CWE-120: Buffer Copy without Checking Size of Input
- CanPrecede CWE-123: Write-what-where Condition
