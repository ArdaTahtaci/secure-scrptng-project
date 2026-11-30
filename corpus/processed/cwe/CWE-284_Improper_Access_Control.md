# CWE-284: Improper Access Control
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/284.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Pillar
Also known as: Authorization

## Description
[CWE-284: Improper Access Control › Description]

The product does not restrict or incorrectly restricts access to a resource from an unauthorized actor.

## Vulnerable Code Patterns
[CWE-284: Improper Access Control › Vulnerable Code Patterns]

Typical vulnerable code for CWE-284 (Improper Access Control), curated by this project (not MITRE text):
- Flask: @app.route('/admin/delete') with no @login_required or role check  admin endpoint reachable by any user
- Express: app.get('/api/admin/users', handler)  missing auth middleware  role taken from req.body.role or req.cookies.isAdmin
- Spring: missing @PreAuthorize / @Secured  permitAll() on sensitive paths  antMatchers("/**").permitAll()
- Hidden-UI only: admin button hidden in frontend, API unchecked  if (user.isAdmin) checked only in JavaScript
- PHP: if ($_GET['admin'] == 1)  role from client  Django: missing @permission_required
- Files/cloud: chmod 777  world-readable files  public S3 bucket  CORS Access-Control-Allow-Origin: * with credentials

Fix for CWE-284: Enforce access control on the server for every request with deny-by-default, centralized authorization checks (roles/permissions/ownership) derived from the authenticated session, never from client-supplied values.
See: Authorization Cheat Sheet, Insecure Direct Object Reference Prevention Cheat Sheet.

## Common Consequences
[CWE-284: Improper Access Control › Common Consequences]

- Scope: Other; Impact: Varies by Context, Gain Privileges or Assume Identity. When any mechanism is not applied or otherwise fails, attackers can compromise the security of the product by gaining privileges, reading sensitive information, executing commands, evading detection, etc.

## Potential Mitigations
[CWE-284: Improper Access Control › Potential Mitigations]

**Phase: Architecture and Design, Operation**

Very carefully manage the setting, management, and handling of privileges. Explicitly manage trust zones in the software.

**Phase: Architecture and Design** (Strategy: Separation of Privilege)

Compartmentalize the system to have "safe" areas where trust boundaries can be unambiguously drawn. Do not allow sensitive data to go outside of the trust boundary and always be careful when interfacing with a compartment outside of the safe area.

Ensure that appropriate compartmentalization is built into the system design, and the compartmentalization allows for and reinforces privilege separation functionality. Architects and designers should rely on the principle of least privilege to decide the appropriate time to use privileges and the time to drop privileges.

## Demonstrative Examples
[CWE-284: Improper Access Control › Demonstrative Examples]

### Example 1
[CWE-284: Improper Access Control › Demonstrative Examples › Example 1]

This code temporarily raises the program's privileges to allow creation of a new user folder.

*Example code (Bad, Python):*

```python
def makeNewUserDir(username):
    if invalidUsername(username):

        #avoid CWE-22 and CWE-78
        print('Usernames cannot contain invalid characters')
        return False

    try:
        raisePrivileges()
        os.mkdir('/home/' + username)
        lowerPrivileges()

    except OSError:
        print('Unable to create new user directory for user:' + username)
        return False

    return True
```

While the program only raises its privilege level to create the folder and immediately lowers it again, if the call to os.mkdir() throws an exception, the call to lowerPrivileges() will not occur. As a result, the program is indefinitely operating in a raised privilege state, possibly allowing further exploitation to occur.

### Example 2
[CWE-284: Improper Access Control › Demonstrative Examples › Example 2]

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

### Example 3
[CWE-284: Improper Access Control › Demonstrative Examples › Example 3]

In 2022, the OT:ICEFALL study examined products by 10 different Operational Technology (OT) vendors. The researchers reported 56 vulnerabilities and said that the products were "insecure by design" [REF-1283]. If exploited, these vulnerabilities often allowed adversaries to change how the products operated, ranging from denial of service to changing the code that the products executed. Since these products were often used in industries such as power, electrical, water, and others, there could even be safety implications.

Multiple vendors did not use any authentication or used client-side authentication for critical functionality in their OT products.

Related OWASP Cheat Sheets: Authorization Cheat Sheet
