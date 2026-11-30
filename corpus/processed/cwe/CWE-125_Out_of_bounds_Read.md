# CWE-125: Out-of-bounds Read
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/125.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base
Also known as: OOB read

## Description
[CWE-125: Out-of-bounds Read › Description]

The product reads data past the end, or before the beginning, of the intended buffer.

## Vulnerable Code Patterns
[CWE-125: Out-of-bounds Read › Vulnerable Code Patterns]

Typical vulnerable code for CWE-125 (Out-of-bounds Read), curated by this project (not MITRE text):
- C: return table[idx];  idx from input without bounds check  negative index
- C: memcpy(out, buf + offset, len)  memcpy  offset/len from packet not checked against buffer size
- C: strlen(buf) on non-null-terminated data  strncpy without terminator then printf("%s")
- C: for (i = 0; i <= n; i++) sum += a[i];  off-by-one read
- C++: vec[i] instead of vec.at(i)  reading past end of std::string data()  parsing length fields (Heartbleed style)

Fix for CWE-125: Validate indexes, offsets and length fields against the actual buffer size before reading, ensure strings are null-terminated, and prefer bounds-checked containers (.at(), std::span) and sanitizers during testing.

## Common Consequences
[CWE-125: Out-of-bounds Read › Common Consequences]

- Scope: Confidentiality; Impact: Read Memory. An attacker could get secret values such as cryptographic keys, PII, memory addresses, or other information that could be used in additional attacks.
- Scope: Confidentiality; Impact: Bypass Protection Mechanism. Out-of-bounds memory could contain memory addresses or other information that can be used to bypass ASLR and other protection mechanisms in order to improve the reliability of exploiting a separate weakness for code execution.
- Scope: Availability; Impact: DoS: Crash, Exit, or Restart. An attacker could cause a segmentation fault or crash by causing memory to be read outside of the bounds of the buffer. This is especially likely when the code reads a variable amount of data and assumes that a sentinel exists to stop the read operation, such as a NUL in a string.
- Scope: Other; Impact: Varies by Context. The read operation could produce other undefined or unexpected results.

## Potential Mitigations
[CWE-125: Out-of-bounds Read › Potential Mitigations]

**Phase: Implementation** (Strategy: Input Validation)

Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does.

When performing input validation, consider all potentially relevant properties, including length, type of input, the full range of acceptable values, missing or extra inputs, syntax, consistency across related fields, and conformance to business rules. As an example of business rule logic, "boat" may be syntactically valid because it only contains alphanumeric characters, but it is not valid if the input is only expected to contain colors such as "red" or "blue."

Do not rely exclusively on looking for malicious or malformed inputs. This is likely to miss at least one undesirable input, especially if the code's environment changes. This can give attackers enough room to bypass the intended validation. However, denylists can be useful for detecting potential attacks or determining which inputs are so malformed that they should be rejected outright.

[CWE-125: Out-of-bounds Read › Potential Mitigations]

To reduce the likelihood of introducing an out-of-bounds read, ensure that you validate and ensure correct calculations for any length argument, buffer size calculation, or offset. Be especially careful of relying on a sentinel (i.e. special character such as NUL) in untrusted inputs.

**Phase: Architecture and Design** (Strategy: Language Selection)

Use a language that provides appropriate memory abstractions.

## Demonstrative Examples
[CWE-125: Out-of-bounds Read › Demonstrative Examples]

### Example 1
[CWE-125: Out-of-bounds Read › Demonstrative Examples › Example 1]

In the following code, the method retrieves a value from an array at a specific array index location that is given as an input parameter to the method

*Example code (Bad, C):*

```c
int getValueFromArray(int *array, int len, int index) {

    int value;

    // check that the array index is less than the maximum

    // length of the array
    if (index < len) {

        // get the value at the specified index of the array
        value = array[index];
    }
    // if array index is invalid then output error message

    // and return value indicating error
    else {
        printf("Value is: %d\n", array[index]);
        value = -1;
    }

    return value;
}
```

However, this method only verifies that the given array index is less than the maximum length of the array but does not check for the minimum value (CWE-839). This will allow a negative value to be accepted as the input array index, which will result in reading data before the beginning of the buffer (CWE-127) and may allow access to sensitive memory. The input array index should be checked to verify that is within the maximum and minimum range required for the array (CWE-129). In this example the if statement should be modified to include a minimum range check, as shown below.

[CWE-125: Out-of-bounds Read › Demonstrative Examples › Example 1]

*Example code (Good, C):*

```c
...

// check that the array index is within the correct

// range of values for the array
if (index >= 0 && index < len) {

...
```

### Example 2
[CWE-125: Out-of-bounds Read › Demonstrative Examples › Example 2]

In the following C/C++ example, the method processMessageFromSocket() will get a message from a socket, save the message into a buffer, and place the contents of the buffer into a structure that contains the message length and the message body. Then a for loop is used to copy the message body into a local character string, which will be passed to another method for processing.

*Example code (Bad, C):*

```c
                 int processMessageFromSocket(int socket) {
    // initialize variable to represent the failure case by default
    		   int success = -1;
                       char buffer[BUFFER_SIZE];
    		   char message[MESSAGE_SIZE];

    // get message from socket and store into buffer
    // for clarity of this example, ignore the possibility that buffer > BUFFER_SIZE
    		   if (getMessage(socket, buffer, BUFFER_SIZE) > 0) {

        // place contents of the buffer into message structure
        		     ExMessage *msg = recastBuffer(buffer);

        // copy message body into string for processing
                             int index;
        		     for (index = 0; index < msg->msgLength; index++) {
            		       message[index] = msg->msgBody[index];
        		     }
        		     message[index] = '\0';
        // process message
        		     success = processMessage(message);
    		   }
    		   return success;
		 }
```

[CWE-125: Out-of-bounds Read › Demonstrative Examples › Example 2]

However, the message length variable (msgLength) from the structure is used as the condition for ending the for loop without validating that msgLength accurately reflects the actual length of the message body (CWE-606). If msgLength indicates a length that is longer than the size of a message body (CWE-130), then this can result in a buffer over-read by reading past the end of the buffer (CWE-126).

## Related Weaknesses
[CWE-125: Out-of-bounds Read › Related Weaknesses]

- ChildOf CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
