# CWE-787: Out-of-bounds Write
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/787.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base
Also known as: Memory Corruption

## Description
[CWE-787: Out-of-bounds Write › Description]

The product writes data past the end, or before the beginning, of the intended buffer.

## Vulnerable Code Patterns
[CWE-787: Out-of-bounds Write › Vulnerable Code Patterns]

Typical vulnerable code for CWE-787 (Out-of-bounds Write), curated by this project (not MITRE text):
- C: arr[index] = value;  index from input without bounds check (index < 0 || index >= len)
- C: for (i = 0; i <= len; i++) buf[i] = src[i];  off-by-one <=
- C: strcpy(dst, src)  strcat  sprintf  memcpy(dst, src, n) with n > sizeof(dst)
- C: buf[strlen(buf) - 1] = 0;  when strlen is 0  negative index
- C++: vec[i] = x  operator[] no bounds check  std::copy into too small container  pointer arithmetic *(p + off) = v

Fix for CWE-787: Validate every index and length against the buffer bounds (including negative values and integer overflow), use bounded APIs and containers with checked access (.at(), std::span), and enable compiler/runtime protections and sanitizers (ASan).

## Common Consequences
[CWE-787: Out-of-bounds Write › Common Consequences]

- Scope: Integrity; Impact: Modify Memory, Execute Unauthorized Code or Commands. Write operations could cause memory corruption. In some cases, an adversary can modify control data such as return addresses in order to execute unexpected code.
- Scope: Availability; Impact: DoS: Crash, Exit, or Restart. Attempting to access out-of-range, invalid, or unauthorized memory could cause the product to crash.
- Scope: Other; Impact: Unexpected State. Subsequent write operations can produce undefined or unexpected results.

## Potential Mitigations
[CWE-787: Out-of-bounds Write › Potential Mitigations]

**Phase: Requirements** (Strategy: Language Selection)

Use a language that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid.

For example, many languages that perform their own memory management, such as Java and Perl, are not subject to buffer overflows. Other languages, such as Ada and C#, typically provide overflow protection, but the protection can be disabled by the programmer.

Be wary that a language's interface to native code may still be subject to overflows, even if the language itself is theoretically safe.

**Phase: Architecture and Design** (Strategy: Libraries or Frameworks)

Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid.

Examples include the Safe C String Library (SafeStr) by Messier and Viega [REF-57], and the Strsafe.h library from Microsoft [REF-56]. These libraries provide safer versions of overflow-prone string-handling functions.

[CWE-787: Out-of-bounds Write › Potential Mitigations]

**Phase: Operation, Build and Compilation** (Strategy: Environment Hardening)

Use automatic buffer overflow detection mechanisms that are offered by certain compilers or compiler extensions. Examples include: the Microsoft Visual Studio /GS flag, Fedora/Red Hat FORTIFY_SOURCE GCC flag, StackGuard, and ProPolice, which provide various mechanisms including canary-based detection and range/index checking.

D3-SFCV (Stack Frame Canary Validation) from D3FEND [REF-1334] discusses canary-based detection in detail.

Effectiveness: Defense in Depth

**Phase: Implementation**

Consider adhering to the following rules when allocating and managing an application's memory:

- Double check that the buffer is as large as specified.
- When using functions that accept a number of bytes to copy, such as strncpy(), be aware that if the destination buffer size is equal to the source buffer size, it may not NULL-terminate the string.
- Check buffer boundaries if accessing the buffer in a loop and make sure there is no danger of writing past the allocated space.
- If necessary, truncate all input strings to a reasonable length before passing them to the copy and concatenation functions.

[CWE-787: Out-of-bounds Write › Potential Mitigations]

**Phase: Operation, Build and Compilation** (Strategy: Environment Hardening)

Run or compile the software using features or extensions that randomly arrange the positions of a program's executable and libraries in memory. Because this makes the addresses unpredictable, it can prevent an attacker from reliably jumping to exploitable code.

Examples include Address Space Layout Randomization (ASLR) [REF-58] [REF-60] and Position-Independent Executables (PIE) [REF-64]. Imported modules may be similarly realigned if their default memory addresses conflict with other modules, in a process known as "rebasing" (for Windows) and "prelinking" (for Linux) [REF-1332] using randomly generated addresses. ASLR for libraries cannot be used in conjunction with prelink since it would require relocating the libraries at run-time, defeating the whole purpose of prelinking.

For more information on these techniques see D3-SAOR (Segment Address Offset Randomization) from D3FEND [REF-1335].

[CWE-787: Out-of-bounds Write › Potential Mitigations]

Effectiveness: Defense in Depth

**Phase: Operation** (Strategy: Environment Hardening)

Use a CPU and operating system that offers Data Execution Protection (using hardware NX or XD bits) or the equivalent techniques that simulate this feature in software, such as PaX [REF-60] [REF-61]. These techniques ensure that any instruction executed is exclusively at a memory address that is part of the code segment.

For more information on these techniques see D3-PSEP (Process Segment Execution Prevention) from D3FEND [REF-1336].

Effectiveness: Defense in Depth

**Phase: Implementation**

Replace unbounded copy functions with analogous functions that support length arguments, such as strcpy with strncpy. Create these if they are not available.

Effectiveness: Moderate

## Demonstrative Examples
[CWE-787: Out-of-bounds Write › Demonstrative Examples]

### Example 1
[CWE-787: Out-of-bounds Write › Demonstrative Examples › Example 1]

The following code attempts to save four different identification numbers into an array.

*Example code (Bad, C):*

```c
int id_sequence[3];

/* Populate the id array. */

id_sequence[0] = 123;
id_sequence[1] = 234;
id_sequence[2] = 345;
id_sequence[3] = 456;
```

Since the array is only allocated to hold three elements, the valid indices are 0 to 2; so, the assignment to id_sequence[3] is out of bounds.

### Example 2
[CWE-787: Out-of-bounds Write › Demonstrative Examples › Example 2]

In the following code, it is possible to request that memcpy move a much larger segment of memory than assumed:

*Example code (Bad, C):*

```c
int returnChunkSize(void *) {

    /* if chunk info is valid, return the size of usable memory,

    * else, return -1 to indicate an error

    */
    ...
}
int main() {
    ...
    memcpy(destBuf, srcBuf, (returnChunkSize(destBuf)-1));
    ...
}
```

If returnChunkSize() happens to encounter an error it will return -1. Notice that the return value is not checked before the memcpy operation (CWE-252), so -1 can be passed as the size argument to memcpy() (CWE-805). Because memcpy() assumes that the value is unsigned, it will be interpreted as MAXINT-1 (CWE-195), and therefore will copy far more memory than is likely available to the destination buffer (CWE-787, CWE-788).

### Example 3
[CWE-787: Out-of-bounds Write › Demonstrative Examples › Example 3]

This code takes an IP address from the user and verifies that it is well formed. It then looks up the hostname and copies it into a buffer.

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

This function allocates a buffer of 64 bytes to store the hostname. However, there is no guarantee that the hostname will not be larger than 64 bytes. If an attacker specifies an address which resolves to a very large hostname, then the function may overwrite sensitive data or even relinquish control flow to the attacker.

[CWE-787: Out-of-bounds Write › Demonstrative Examples › Example 3]

Note that this example also contains an unchecked return value (CWE-252) that can lead to a NULL pointer dereference (CWE-476).

### Example 4
[CWE-787: Out-of-bounds Write › Demonstrative Examples › Example 4]

This code applies an encoding procedure to an input string and stores it into a buffer.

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

[CWE-787: Out-of-bounds Write › Demonstrative Examples › Example 4]

The programmer attempts to encode the ampersand character in the user-controlled string. However, the length of the string is validated before the encoding procedure is applied. Furthermore, the programmer assumes encoding expansion will only expand a given character by a factor of 4, while the encoding of the ampersand expands by 5. As a result, when the encoding procedure expands the string it is possible to overflow the destination buffer if the attacker provides a string of many ampersands.

### Example 5
[CWE-787: Out-of-bounds Write › Demonstrative Examples › Example 5]

In the following C/C++ code, a utility function is used to trim trailing whitespace from a character string. The function copies the input string to a local character string and uses a while statement to remove the trailing whitespace by moving backward through the string and overwriting whitespace with a NUL character.

*Example code (Bad, C):*

```c
char* trimTrailingWhitespace(char *strMessage, int length) {
    char *retMessage;
    char *message = malloc(sizeof(char)*(length+1));

    // copy input string to a temporary string
    char message[length+1];
    int index;
    for (index = 0; index < length; index++) {
        message[index] = strMessage[index];
    }
    message[index] = '\0';

    // trim trailing whitespace
    int len = index-1;
    while (isspace(message[len])) {
        message[len] = '\0';
        len--;
    }

    // return string without trailing whitespace
    retMessage = message;
    return retMessage;
}
```

[CWE-787: Out-of-bounds Write › Demonstrative Examples › Example 5]

However, this function can cause a buffer underwrite if the input character string contains all whitespace. On some systems the while statement will move backwards past the beginning of a character string and will call the isspace() function on an address outside of the bounds of the local buffer.

### Example 6
[CWE-787: Out-of-bounds Write › Demonstrative Examples › Example 6]

The following code allocates memory for a maximum number of widgets. It then gets a user-specified number of widgets, making sure that the user does not request too many. It then initializes the elements of the array using InitializeWidget(). Because the number of widgets can vary for each request, the code inserts a NULL pointer to signify the location of the last widget.

*Example code (Bad, C):*

```c
int i;
unsigned int numWidgets;
Widget **WidgetList;

numWidgets = GetUntrustedSizeValue();
if ((numWidgets == 0) || (numWidgets > MAX_NUM_WIDGETS)) {
    ExitError("Incorrect number of widgets requested!");
}
WidgetList = (Widget **)malloc(numWidgets * sizeof(Widget *));
printf("WidgetList ptr=%p\n", WidgetList);
for(i=0; i<numWidgets; i++) {
    WidgetList[i] = InitializeWidget();
}
WidgetList[numWidgets] = NULL;
showWidgets(WidgetList);
```

[CWE-787: Out-of-bounds Write › Demonstrative Examples › Example 6]

However, this code contains an off-by-one calculation error (CWE-193). It allocates exactly enough space to contain the specified number of widgets, but it does not include the space for the NULL pointer. As a result, the allocated buffer is smaller than it is supposed to be (CWE-131). So if the user ever requests MAX_NUM_WIDGETS, there is an out-of-bounds write (CWE-787) when the NULL is assigned. Depending on the environment and compilation settings, this could cause memory corruption.

### Example 7
[CWE-787: Out-of-bounds Write › Demonstrative Examples › Example 7]

The following is an example of code that may result in a buffer underwrite. This code is attempting to replace the substring "Replace Me" in destBuf with the string stored in srcBuf. It does so by using the function strstr(), which returns a pointer to the found substring in destBuf. Using pointer arithmetic, the starting index of the substring is found.

*Example code (Bad, C):*

```c
int main() {
    ...
                         char *result = strstr(destBuf, "Replace Me");
                         int idx = result - destBuf;
                         strcpy(&destBuf[idx], srcBuf);
                         ...
}
```

In the case where the substring is not found in destBuf, strstr() will return NULL, causing the pointer arithmetic to be undefined, potentially setting the value of idx to a negative number. If idx is negative, this will result in a buffer underwrite of destBuf.

## Related Weaknesses
[CWE-787: Out-of-bounds Write › Related Weaknesses]

- ChildOf CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
