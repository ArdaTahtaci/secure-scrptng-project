# CWE-862: Missing Authorization
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/862.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Class
Also known as: AuthZ

## Description
[CWE-862: Missing Authorization › Description]

The product does not perform an authorization check when an actor attempts to access a resource or perform an action.

## Vulnerable Code Patterns
[CWE-862: Missing Authorization › Vulnerable Code Patterns]

Typical vulnerable code for CWE-862 (Missing Authorization), curated by this project (not MITRE text):
- Flask: @app.route('/admin/users/<id>/delete')  @login_required present but no role/permission check
- Express: router.delete('/api/posts/:id', auth, (req,res) => Post.findByIdAndDelete(req.params.id))  no owner or role check
- Django: def delete_user(request, id): User.objects.get(id=id).delete()  missing @permission_required / user.has_perm
- Spring: @DeleteMapping("/users/{id}") without @PreAuthorize("hasRole('ADMIN')")  missing @Secured
- PHP: delete.php?id=5 checks only isset($_SESSION['user'])  ASP.NET: missing [Authorize(Roles="Admin")]
- GraphQL resolvers / internal API routes with no authorization check

Fix for CWE-862: Perform an explicit server-side authorization check on every protected action and resource (role, permission and ownership), deny by default, and centralize the check in middleware or policy code.
See: Authorization Cheat Sheet, Insecure Direct Object Reference Prevention Cheat Sheet.

## Common Consequences
[CWE-862: Missing Authorization › Common Consequences]

- Scope: Confidentiality; Impact: Read Application Data, Read Files or Directories. An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data.
- Scope: Integrity; Impact: Modify Application Data, Modify Files or Directories. An attacker could modify sensitive data, either by writing the data directly to a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to write the data.
- Scope: Access Control; Impact: Gain Privileges or Assume Identity, Bypass Protection Mechanism. An attacker could gain privileges by modifying or reading critical data directly, or by accessing privileged functionality.
- Scope: Availability; Impact: DoS: Crash, Exit, or Restart, DoS: Resource Consumption (CPU), DoS: Resource Consumption (Memory), DoS: Resource Consumption (Other). An attacker could gain unauthorized access to resources on the system and excessively consume those resources, leading to a denial of service.

## Potential Mitigations
[CWE-862: Missing Authorization › Potential Mitigations]

**Phase: Architecture and Design**

Divide the product into anonymous, normal, privileged, and administrative areas. Reduce the attack surface by carefully mapping roles with data and functionality. Use role-based access control (RBAC) [REF-229] to enforce the roles at the appropriate boundaries.

Note that this approach may not protect against horizontal authorization, i.e., it will not protect a user from attacking others with the same role.

**Phase: Architecture and Design**

Ensure that access control checks are performed related to the business logic. These checks may be different than the access control checks that are applied to more generic resources such as files, connections, processes, memory, and database records. For example, a database may restrict access for medical records to a specific database user, but each record might only be intended to be accessible to the patient and the patient's doctor [REF-7].

[CWE-862: Missing Authorization › Potential Mitigations]

**Phase: Architecture and Design** (Strategy: Libraries or Frameworks)

Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid.

For example, consider using authorization frameworks such as the JAAS Authorization Framework [REF-233] and the OWASP ESAPI Access Control feature [REF-45].

**Phase: Architecture and Design**

For web applications, make sure that the access control mechanism is enforced correctly at the server side on every page. Users should not be able to access any unauthorized functionality or information by simply requesting direct access to that page.

One way to do this is to ensure that all pages containing sensitive information are not cached, and that all such pages restrict access to requests that are accompanied by an active and authenticated session token associated with a user who has the required permissions to access that page.

[CWE-862: Missing Authorization › Potential Mitigations]

**Phase: System Configuration, Installation**

Use the access control capabilities of your operating system and server environment and define your access control lists accordingly. Use a "default deny" policy when defining these ACLs.

## Demonstrative Examples
[CWE-862: Missing Authorization › Demonstrative Examples]

### Example 1
[CWE-862: Missing Authorization › Demonstrative Examples › Example 1]

This function runs an arbitrary SQL query on a given database, returning the result of the query.

*Example code (Bad, PHP):*

```php
function runEmployeeQuery($dbName, $name){
    mysql_select_db($dbName,$globalDbHandle) or die("Could not open Database".$dbName);
    //Use a prepared statement to avoid CWE-89
    $preparedStatement = $globalDbHandle->prepare('SELECT * FROM employees WHERE name = :name');
    $preparedStatement->execute(array(':name' => $name));
    return $preparedStatement->fetchAll();
}
/.../

$employeeRecord = runEmployeeQuery('EmployeeDB',$_GET['EmployeeName']);
```

While this code is careful to avoid SQL Injection, the function does not confirm the user sending the query is authorized to do so. An attacker may be able to obtain sensitive employee information from the database.

### Example 2
[CWE-862: Missing Authorization › Demonstrative Examples › Example 2]

The following program could be part of a bulletin board system that allows users to send private messages to each other. This program intends to authenticate the user before deciding whether a private message should be displayed. Assume that LookupMessageObject() ensures that the $id argument is numeric, constructs a filename based on that id, and reads the message details from that file. Also assume that the program stores all private messages for all users in the same directory.

*Example code (Bad, Perl):*

```perl
sub DisplayPrivateMessage {
    my($id) = @_;
    my $Message = LookupMessageObject($id);
    print "From: " . encodeHTML($Message->{from}) . "<br>\n";
    print "Subject: " . encodeHTML($Message->{subject}) . "\n";
    print "<hr>\n";
    print "Body: " . encodeHTML($Message->{body}) . "\n";
}

my $q = new CGI;
# For purposes of this example, assume that CWE-309 and

# CWE-523 do not apply.
if (! AuthenticateUser($q->param('username'), $q->param('password'))) {
    ExitError("invalid username or password");
}

my $id = $q->param('id');
DisplayPrivateMessage($id);
```

[CWE-862: Missing Authorization › Demonstrative Examples › Example 2]

While the program properly exits if authentication fails, it does not ensure that the message is addressed to the user. As a result, an authenticated attacker could provide any arbitrary identifier and read private messages that were intended for other users.

One way to avoid this problem would be to ensure that the "to" field in the message object matches the username of the authenticated user.

## Related Weaknesses
[CWE-862: Missing Authorization › Related Weaknesses]

- ChildOf CWE-285: Improper Authorization
- ChildOf CWE-284: Improper Access Control

Related OWASP Cheat Sheets: Authorization Cheat Sheet
