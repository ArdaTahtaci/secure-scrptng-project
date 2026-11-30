# CWE-639: Authorization Bypass Through User-Controlled Key
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/639.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base
Also known as: Insecure Direct Object Reference / IDOR, Broken Object Level Authorization / BOLA, Horizontal Authorization

## Description
[CWE-639: Authorization Bypass Through User-Controlled Key › Description]

The system's authorization functionality does not prevent one user from gaining access to another user's data or record by modifying the key value identifying the data.

## Vulnerable Code Patterns
[CWE-639: Authorization Bypass Through User-Controlled Key › Vulnerable Code Patterns]

Typical vulnerable code for CWE-639 (Authorization Bypass Through User-Controlled Key (IDOR)), curated by this project (not MITRE text):
- Express: Order.findById(req.params.id)  returned without checking order.userId === req.user.id
- Flask: invoice = Invoice.query.get(request.args['id'])  Invoice.query.get  no ownership check  /api/users/<user_id>/profile
- Django: Document.objects.get(pk=pk)  instead of Document.objects.get(pk=pk, owner=request.user)
- Java: repository.findById(id)  @GetMapping("/accounts/{id}") with @PathVariable id, no owner check
- PHP: SELECT * FROM orders WHERE id = $_GET['id']  missing AND user_id = $_SESSION['uid']
- Hidden form field user_id / account_id trusted  sequential numeric IDs in URL

Fix for CWE-639: Check on every request that the authenticated user is authorized for the referenced object, e.g. scope queries to the session user (WHERE id=? AND owner_id=?); random UUIDs alone are not a fix.
See: Insecure Direct Object Reference Prevention Cheat Sheet, Authorization Cheat Sheet.

## Extended Description
[CWE-639: Authorization Bypass Through User-Controlled Key › Extended Description]

It is likely that an attacker would have to be an authenticated user in the system. However, the authorization process would not properly check the data access operation to ensure that the authenticated user performing the operation has sufficient entitlements to perform the requested data access, hence bypassing any other authorization checks present in the system.

For example, attackers can look at places where user specific data is retrieved (e.g. search screens) and determine whether the key for the item being looked up is controllable externally. The key may be a hidden field in the HTML form field, might be passed as a URL parameter or as an unencrypted cookie variable, then in each of these cases it will be possible to tamper with the key value.

## Common Consequences
[CWE-639: Authorization Bypass Through User-Controlled Key › Common Consequences]

- Scope: Access Control; Impact: Bypass Protection Mechanism. Access control checks for specific user data or functionality can be bypassed.
- Scope: Access Control; Impact: Gain Privileges or Assume Identity. Horizontal escalation of privilege is possible (one user can view/modify information of another user).
- Scope: Access Control; Impact: Gain Privileges or Assume Identity. Vertical escalation of privilege is possible if the user-controlled key is actually a flag that indicates administrator status, allowing the attacker to gain administrative access.

## Potential Mitigations
[CWE-639: Authorization Bypass Through User-Controlled Key › Potential Mitigations]

**Phase: Architecture and Design**

For each and every data access, ensure that the user has sufficient privilege to access the record that is being requested.

**Phase: Architecture and Design, Implementation**

Make sure that the key that is used in the lookup of a specific user's record is not controllable externally by the user or that any tampering can be detected.

**Phase: Architecture and Design**

Use encryption in order to make it more difficult to guess other legitimate values of the key or associate a digital signature with the key so that the server can verify that there has been no tampering.

## Demonstrative Examples
[CWE-639: Authorization Bypass Through User-Controlled Key › Demonstrative Examples]

### Example 1
[CWE-639: Authorization Bypass Through User-Controlled Key › Demonstrative Examples › Example 1]

The following code uses a parameterized statement, which escapes metacharacters and prevents SQL injection vulnerabilities, to construct and execute a SQL query that searches for an invoice matching the specified identifier [1]. The identifier is selected from a list of all invoices associated with the current authenticated user.

*Example code (Bad, C#):*

```csharp
...
		  conn = new SqlConnection(_ConnectionString);
		  conn.Open();
		  int16 id = System.Convert.ToInt16(invoiceID.Text);
		  SqlCommand query = new SqlCommand( "SELECT * FROM invoices WHERE id = @id", conn);
		  query.Parameters.AddWithValue("@id", id);
		  SqlDataReader objReader = objCommand.ExecuteReader();
		  ...
```

The problem is that the developer has not considered all of the possible values of id. Although the interface generates a list of invoice identifiers that belong to the current user, an attacker can bypass this interface to request any desired invoice. Because the code in this example does not check to ensure that the user has permission to access the requested invoice, it will display any invoice, even if it does not belong to the current user.

## Related Weaknesses
[CWE-639: Authorization Bypass Through User-Controlled Key › Related Weaknesses]

- ChildOf CWE-863: Incorrect Authorization
- ChildOf CWE-284: Improper Access Control

Related OWASP Cheat Sheets: Insecure Direct Object Reference Prevention Cheat Sheet, Authorization Cheat Sheet
