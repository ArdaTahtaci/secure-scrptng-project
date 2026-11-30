# CWE-20: Improper Input Validation
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/20.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Class

## Description
[CWE-20: Improper Input Validation › Description]

The product receives input or data, but it does not validate or incorrectly validates that the input has the properties that are required to process the data safely and correctly.

## Vulnerable Code Patterns
[CWE-20: Improper Input Validation › Vulnerable Code Patterns]

Typical vulnerable code for CWE-20 (Improper Input Validation), curated by this project (not MITRE text):
- Python: qty = int(request.form['qty'])  no range check  negative quantity or price accepted
- Node.js: const age = req.body.age  used without type/length check  JSON body trusted as-is  no schema (Joi, zod, express-validator)
- Java: Integer.parseInt(request.getParameter("count"))  no bounds check  missing @Valid / Bean Validation @Size @Min @Pattern
- PHP: $id = $_GET['id']  used directly  no filter_var() / FILTER_VALIDATE_INT
- Regex: denylist or unanchored pattern re.match("[a-z]+", s) without ^...$  catastrophic backtracking (ReDoS)
- Client-side only validation (HTML required/maxlength) with no server-side check  C: array index from input without bounds check

Fix for CWE-20: Validate all input server-side as early as possible using allowlists: enforce type, length, format (anchored regex) and range with a schema/validation library, rejecting invalid data rather than trying to fix it.
See: Input Validation Cheat Sheet.

## Common Consequences
[CWE-20: Improper Input Validation › Common Consequences]

- Scope: Availability; Impact: DoS: Crash, Exit, or Restart, DoS: Resource Consumption (CPU), DoS: Resource Consumption (Memory). An attacker could provide unexpected values and cause a program crash or arbitrary control of resource allocation, leading to excessive consumption of resources such as memory and CPU.
- Scope: Confidentiality; Impact: Read Memory, Read Files or Directories. An attacker could read confidential data if they are able to control resource references.
- Scope: Integrity, Confidentiality, Availability; Impact: Modify Memory, Execute Unauthorized Code or Commands. An attacker could use malicious input to modify data or possibly alter control flow in unexpected ways, including arbitrary command execution.

## Potential Mitigations
[CWE-20: Improper Input Validation › Potential Mitigations]

**Phase: Architecture and Design** (Strategy: Attack Surface Reduction)

Consider using language-theoretic security (LangSec) techniques that characterize inputs using a formal language and build "recognizers" for that language. This effectively requires parsing to be a distinct layer that effectively enforces a boundary between raw input and internal data representations, instead of allowing parser code to be scattered throughout the program, where it could be subject to errors or inconsistencies that create weaknesses. [REF-1109] [REF-1110] [REF-1111]

**Phase: Architecture and Design** (Strategy: Libraries or Frameworks)

Use an input validation framework such as Struts or the OWASP ESAPI Validation API. Note that using a framework does not automatically address all input validation problems; be mindful of weaknesses that could arise from misusing the framework itself (CWE-1173).

[CWE-20: Improper Input Validation › Potential Mitigations]

**Phase: Architecture and Design, Implementation** (Strategy: Attack Surface Reduction)

Understand all the potential areas where untrusted inputs can enter the product, including but not limited to: parameters or arguments, cookies, anything read from the network, environment variables, reverse DNS lookups, query results, request headers, URL components, e-mail, files, filenames, databases, and any external systems that provide data to the application. Remember that such inputs may be obtained indirectly through API calls.

**Phase: Implementation** (Strategy: Input Validation)

Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does.

When performing input validation, consider all potentially relevant properties, including length, type of input, the full range of acceptable values, missing or extra inputs, syntax, consistency across related fields, and conformance to business rules. As an example of business rule logic, "boat" may be syntactically valid because it only contains alphanumeric characters, but it is not valid if the input is only expected to contain colors such as "red" or "blue."

[CWE-20: Improper Input Validation › Potential Mitigations]

Do not rely exclusively on looking for malicious or malformed inputs. This is likely to miss at least one undesirable input, especially if the code's environment changes. This can give attackers enough room to bypass the intended validation. However, denylists can be useful for detecting potential attacks or determining which inputs are so malformed that they should be rejected outright.

Effectiveness: High

**Phase: Architecture and Design**

For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values would be submitted to the server.

Even though client-side checks provide minimal benefits with respect to server-side security, they are still useful. First, they can support intrusion detection. If the server receives input that should have been rejected by the client, then it may be an indication of an attack. Second, client-side error-checking can provide helpful feedback to the user about the expectations for valid input. Third, there may be a reduction in server-side processing time for accidental input errors, although this is typically a small savings.

[CWE-20: Improper Input Validation › Potential Mitigations]

**Phase: Implementation**

When your application combines data from multiple sources, perform the validation after the sources have been combined. The individual data elements may pass the validation step but violate the intended restrictions after they have been combined.

**Phase: Implementation**

Be especially careful to validate all input when invoking code that crosses language boundaries, such as from an interpreted language to native code. This could create an unexpected interaction between the language boundaries. Ensure that you are not violating any of the expectations of the language with which you are interfacing. For example, even though Java may not be susceptible to buffer overflows, providing a large argument in a call to native code might trigger an overflow.

**Phase: Implementation**

Directly convert your input type into the expected data type, such as using a conversion function that translates a string into a number. After converting to the expected data type, ensure that the input's values fall within the expected range of allowable values and that multi-field consistencies are maintained.

[CWE-20: Improper Input Validation › Potential Mitigations]

**Phase: Implementation**

Inputs should be decoded and canonicalized to the application's current internal representation before being validated (CWE-180, CWE-181). Make sure that your application does not inadvertently decode the same input twice (CWE-174). Such errors could be used to bypass allowlist schemes by introducing dangerous inputs after they have been checked. Use libraries such as the OWASP ESAPI Canonicalization control.

Consider performing repeated canonicalization until your input does not change any more. This will avoid double-decoding and similar scenarios, but it might inadvertently modify inputs that are allowed to contain properly-encoded dangerous content.

**Phase: Implementation**

When exchanging data between components, ensure that both components are using the same character encoding. Ensure that the proper encoding is applied at each interface. Explicitly set the encoding you are using whenever the protocol allows you to do so.

## Demonstrative Examples
[CWE-20: Improper Input Validation › Demonstrative Examples]

### Example 1
[CWE-20: Improper Input Validation › Demonstrative Examples › Example 1]

This example demonstrates a shopping interaction in which the user is free to specify the quantity of items to be purchased and a total is calculated.

*Example code (Bad, Java):*

```java
...
public static final double price = 20.00;
int quantity = currentUser.getAttribute("quantity");
double total = price * quantity;
chargeUser(total);
...
```

The user has no control over the price variable, however the code does not prevent a negative value from being specified for quantity. If an attacker were to provide a negative value, then the user would have their account credited instead of debited.

### Example 2
[CWE-20: Improper Input Validation › Demonstrative Examples › Example 2]

This example asks the user for a height and width of an m X n game board with a maximum dimension of 100 squares.

*Example code (Bad, C):*

```c
...
#define MAX_DIM 100
...
/* board dimensions */

int m,n, error;
board_square_t *board;
printf("Please specify the board height: \n");
error = scanf("%d", &m);
if ( EOF == error ){
    die("No integer passed: Die evil hacker!\n");
}
printf("Please specify the board width: \n");
error = scanf("%d", &n);
if ( EOF == error ){
    die("No integer passed: Die evil hacker!\n");
}
if ( m > MAX_DIM || n > MAX_DIM ) {
    die("Value too large: Die evil hacker!\n");
}
board = (board_square_t*) malloc( m * n * sizeof(board_square_t));
...
```

While this code checks to make sure the user cannot specify large, positive integers and consume too much memory, it does not check for negative values supplied by the user. As a result, an attacker can perform a resource consumption (CWE-400) attack against this program by specifying two, large negative values that will not overflow, resulting in a very large memory allocation (CWE-789) and possibly a system crash. Alternatively, an attacker can provide very large negative values which will cause an integer overflow (CWE-190) and unexpected behavior will follow depending on how the values are treated in the remainder of the program.

### Example 3
[CWE-20: Improper Input Validation › Demonstrative Examples › Example 3]

The following example shows a PHP application in which the programmer attempts to display a user's birthday and homepage.

*Example code (Bad, PHP):*

```php
$birthday = $_GET['birthday'];
$homepage = $_GET['homepage'];
echo "Birthday: $birthday<br>Homepage: <a href=$homepage>click here</a>"
```

The programmer intended for $birthday to be in a date format and $homepage to be a valid URL. However, since the values are derived from an HTTP request, if an attacker can trick a victim into clicking a crafted URL with <script> tags providing the values for birthday and / or homepage, then the script will run on the client's browser when the web server echoes the content. Notice that even if the programmer were to defend the $birthday variable by restricting input to integers and dashes, it would still be possible for an attacker to provide a string of the form:

[CWE-20: Improper Input Validation › Demonstrative Examples › Example 3]

*Example code (Attack):*

```
2009-01-09--
```

If this data were used in a SQL statement, it would treat the remainder of the statement as a comment. The comment could disable other security-related logic in the statement. In this case, encoding combined with input validation would be a more useful protection mechanism.

Furthermore, an XSS (CWE-79) attack or SQL injection (CWE-89) are just a few of the potential consequences when input validation is not used. Depending on the context of the code, CRLF Injection (CWE-93), Argument Injection (CWE-88), or Command Injection (CWE-77) may also be possible.

### Example 4
[CWE-20: Improper Input Validation › Demonstrative Examples › Example 4]

The following example takes a user-supplied value to allocate an array of objects and then operates on the array.

*Example code (Bad, Java):*

```java
private void buildList ( int untrustedListSize ){
    if ( 0 > untrustedListSize ){
        die("Negative value supplied for list size, die evil hacker!");
    }
    Widget[] list = new Widget [ untrustedListSize ];
    list[0] = new Widget();
}
```

This example attempts to build a list from a user-specified value, and even checks to ensure a non-negative value is supplied. If, however, a 0 value is provided, the code will build an array of size 0 and then try to store a new Widget in the first location, causing an exception to be thrown.

### Example 5
[CWE-20: Improper Input Validation › Demonstrative Examples › Example 5]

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

## Related Weaknesses
[CWE-20: Improper Input Validation › Related Weaknesses]

- ChildOf CWE-707: Improper Neutralization
- PeerOf CWE-345: Insufficient Verification of Data Authenticity
- CanPrecede CWE-22: Improper Limitation of a Pathname to a Restricted Directory
- CanPrecede CWE-41: Improper Resolution of Path Equivalence
- CanPrecede CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component
- CanPrecede CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
- CanPrecede CWE-770: Allocation of Resources Without Limits or Throttling

Related OWASP Cheat Sheets: Input Validation Cheat Sheet
