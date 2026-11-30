# CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/89.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base
Also known as: SQL Injection, SQLi

## Description
[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Description]

The product constructs all or part of an SQL command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended SQL command when it is sent to a downstream component. Without sufficient removal or quoting of SQL syntax in user-controllable inputs, the generated SQL query can cause those inputs to be interpreted as SQL instead of ordinary user data.

## Vulnerable Code Patterns
[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Vulnerable Code Patterns]

Typical vulnerable code for CWE-89 (SQL Injection), curated by this project (not MITRE text):
- Python: cursor.execute("SELECT * FROM users WHERE id = " + user_id)  cursor.execute(f"... '{name}'")  % formatting  .format()
- Node.js: db.query(`SELECT * FROM users WHERE name = '${req.query.name}'`)  connection.query("..." + req.body.id)  sequelize.query(raw)
- Java: Statement stmt = conn.createStatement(); stmt.executeQuery("SELECT ... WHERE id=" + id)  Statement.executeQuery  executeUpdate
- PHP: mysqli_query($conn, "SELECT * FROM users WHERE id=" . $_GET['id'])  mysql_query  $pdo->query("..." . $_POST['x'])
- C#: new SqlCommand("SELECT ... '" + txt + "'", conn)  SqlCommand  string.Format  Go: db.Query("SELECT ... " + id)  fmt.Sprintf
- ORM raw: User.objects.raw(f"...")  .extra()  Hibernate createQuery("..." + n)

[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Vulnerable Code Patterns]

Fix for CWE-89: Use parameterized queries / prepared statements (placeholders such as ? or %s with bound parameters) or a safe ORM API; allowlist-validate table/column names and ORDER BY, and use least-privilege DB accounts.
See: SQL Injection Prevention Cheat Sheet, Query Parameterization Cheat Sheet, Injection Prevention Cheat Sheet.

## Common Consequences
[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Common Consequences]

- Scope: Confidentiality, Integrity, Availability; Impact: Execute Unauthorized Code or Commands. Adversaries could execute system commands, typically by changing the SQL statement to redirect output to a file that can then be executed.
- Scope: Confidentiality; Impact: Read Application Data. Since SQL databases generally hold sensitive data, loss of confidentiality is a frequent problem with SQL injection vulnerabilities.
- Scope: Authentication; Impact: Gain Privileges or Assume Identity, Bypass Protection Mechanism. If poor SQL commands are used to check user names and passwords or perform other kinds of authentication, it may be possible to connect to the product as another user with no previous knowledge of the password.
- Scope: Access Control; Impact: Bypass Protection Mechanism. If authorization information is held in a SQL database, it may be possible to change this information through the successful exploitation of a SQL injection vulnerability.
- Scope: Integrity; Impact: Modify Application Data. Just as it may be possible to read sensitive information, it is also possible to modify or even delete this information with a SQL injection attack.

## Potential Mitigations
[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Potential Mitigations]

**Phase: Architecture and Design** (Strategy: Libraries or Frameworks)

Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid [REF-1482].

For example, consider using persistence layers such as Hibernate or Enterprise Java Beans, which can provide significant protection against SQL injection if used properly.

**Phase: Architecture and Design** (Strategy: Parameterization)

If available, use structured mechanisms that automatically enforce the separation between data and code. These mechanisms may be able to provide the relevant quoting, encoding, and validation automatically, instead of relying on the developer to provide this capability at every point where output is generated.

Process SQL queries using prepared statements, parameterized queries, or stored procedures. These features should accept parameters or variables and support strong typing. Do not dynamically construct and execute query strings within these features using "exec" or similar functionality, since this may re-introduce the possibility of SQL injection. [REF-867]

[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Potential Mitigations]

**Phase: Architecture and Design, Operation** (Strategy: Environment Hardening)

Run your code using the lowest privileges that are required to accomplish the necessary tasks [REF-76]. If possible, create isolated accounts with limited privileges that are only used for a single task. That way, a successful attack will not immediately give the attacker access to the rest of the software or its environment. For example, database applications rarely need to run as the database administrator, especially in day-to-day operations.

Specifically, follow the principle of least privilege when creating user accounts to a SQL database. The database users should only have the minimum privileges necessary to use their account. If the requirements of the system indicate that a user can read and modify their own data, then limit their privileges so they cannot read/write others' data. Use the strictest permissions possible on all database objects, such as execute-only for stored procedures.

[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Potential Mitigations]

**Phase: Architecture and Design**

For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values would be submitted to the server.

**Phase: Implementation** (Strategy: Output Encoding)

While it is risky to use dynamically-generated query strings, code, or commands that mix control and data together, sometimes it may be unavoidable. Properly quote arguments and escape any special characters within those arguments. The most conservative approach is to escape or filter all characters that do not pass an extremely strict allowlist (such as everything that is not alphanumeric or white space). If some special characters are still needed, such as white space, wrap each argument in quotes after the escaping/filtering step. Be careful of argument injection (CWE-88).

[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Potential Mitigations]

Instead of building a new implementation, such features may be available in the database or programming language. For example, the Oracle DBMS_ASSERT package can check or enforce that parameters have certain properties that make them less vulnerable to SQL injection. For MySQL, the mysql_real_escape_string() API function is available in both C and PHP.

**Phase: Implementation** (Strategy: Input Validation)

Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does.

When performing input validation, consider all potentially relevant properties, including length, type of input, the full range of acceptable values, missing or extra inputs, syntax, consistency across related fields, and conformance to business rules. As an example of business rule logic, "boat" may be syntactically valid because it only contains alphanumeric characters, but it is not valid if the input is only expected to contain colors such as "red" or "blue."

[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Potential Mitigations]

Do not rely exclusively on looking for malicious or malformed inputs. This is likely to miss at least one undesirable input, especially if the code's environment changes. This can give attackers enough room to bypass the intended validation. However, denylists can be useful for detecting potential attacks or determining which inputs are so malformed that they should be rejected outright.

When constructing SQL query strings, use stringent allowlists that limit the character set based on the expected value of the parameter in the request. This will indirectly limit the scope of an attack, but this technique is less important than proper output encoding and escaping.

Note that proper output encoding, escaping, and quoting is the most effective solution for preventing SQL injection, although input validation may provide some defense-in-depth. This is because it effectively limits what will appear in output. Input validation will not always prevent SQL injection, especially if you are required to support free-form text fields that could contain arbitrary characters. For example, the name "O'Reilly" would likely pass the validation step, since it is a common last name in the English language. However, it cannot be directly inserted into the database because it contains the "'" apostrophe character, which would need to be escaped or otherwise handled. In this case, stripping the apostrophe might reduce the risk of SQL injection, but it would produce incorrect behavior because the wrong name would be recorded.

[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Potential Mitigations]

When feasible, it may be safest to disallow meta-characters entirely, instead of escaping them. This will provide some defense in depth. After the data is entered into the database, later processes may neglect to escape meta-characters before use, and you may not have control over those processes.

**Phase: Architecture and Design** (Strategy: Enforcement by Conversion)

When the set of acceptable objects, such as filenames or URLs, is limited or known, create a mapping from a set of fixed input values (such as numeric IDs) to the actual filenames or URLs, and reject all other inputs.

**Phase: Implementation**

Ensure that error messages only contain minimal details that are useful to the intended audience and no one else. The messages need to strike the balance between being too cryptic (which can confuse users) or being too detailed (which may reveal more than intended). The messages should not reveal the methods that were used to determine the error. Attackers can use detailed information to refine or optimize their original attack, thereby increasing their chances of success.

[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Potential Mitigations]

If errors must be captured in some detail, record them in log messages, but consider what could occur if the log messages can be viewed by attackers. Highly sensitive information such as passwords should never be saved to log files.

Avoid inconsistent messaging that might accidentally tip off an attacker about internal state, such as whether a user account exists or not.

In the context of SQL Injection, error messages revealing the structure of a SQL query can help attackers tailor successful attack strings.

**Phase: Operation** (Strategy: Firewall)

Use an application firewall that can detect attacks against this weakness. It can be beneficial in cases in which the code cannot be fixed (because it is controlled by a third party), as an emergency prevention measure while more comprehensive software assurance measures are applied, or to provide defense in depth [REF-1481.

Effectiveness: Moderate

[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Potential Mitigations]

**Phase: Operation, Implementation** (Strategy: Environment Hardening)

When using PHP, configure the application so that it does not use register_globals. During implementation, develop the application so that it does not rely on this feature, but be wary of implementing a register_globals emulation that is subject to weaknesses such as CWE-95, CWE-621, and similar issues.

## Demonstrative Examples
[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Demonstrative Examples]

### Example 1
[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Demonstrative Examples › Example 1]

In 2008, a large number of web servers were compromised using the same SQL injection attack string. This single string worked against many different programs. The SQL injection was then used to modify the web sites to serve malicious code.

### Example 2
[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Demonstrative Examples › Example 2]

The following code dynamically constructs and executes a SQL query that searches for items matching a specified name. The query restricts the items displayed to those where owner matches the user name of the currently-authenticated user.

*Example code (Bad, C#):*

```csharp
...
string userName = ctx.getAuthenticatedUserName();
string query = "SELECT * FROM items WHERE owner = '" + userName + "' AND itemname = '" + ItemName.Text + "'";
sda = new SqlDataAdapter(query, conn);
DataTable dt = new DataTable();
sda.Fill(dt);
...
```

The query that this code intends to execute follows:

*Example code (Informative):*

```
SELECT * FROM items WHERE owner = <userName> AND itemname = <itemName>;
```

However, because the query is constructed dynamically by concatenating a constant base query string and a user input string, the query only behaves correctly if itemName does not contain a single-quote character. If an attacker with the user name wiley enters the string:

[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Demonstrative Examples › Example 2]

*Example code (Attack):*

```
name' OR 'a'='a
```

for itemName, then the query becomes the following:

*Example code (Attack):*

```
SELECT * FROM items WHERE owner = 'wiley' AND itemname = 'name' OR 'a'='a';
```

The addition of the:

*Example code (Attack):*

```
OR 'a'='a
```

condition causes the WHERE clause to always evaluate to true, so the query becomes logically equivalent to the much simpler query:

*Example code (Attack):*

```
SELECT * FROM items;
```

This simplification of the query allows the attacker to bypass the requirement that the query only return items owned by the authenticated user; the query now returns all entries stored in the items table, regardless of their specified owner.

### Example 3
[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Demonstrative Examples › Example 3]

This example examines the effects of a different malicious value passed to the query constructed and executed in the previous example.

If an attacker with the user name wiley enters the string:

*Example code (Attack):*

```
name'; DELETE FROM items; --
```

for itemName, then the query becomes the following two queries:

*Example code (Attack, SQL):*

```sql
SELECT * FROM items WHERE owner = 'wiley' AND itemname = 'name';
DELETE FROM items;
--'
```

Many database servers, including Microsoft(R) SQL Server 2000, allow multiple SQL statements separated by semicolons to be executed at once. While this attack string results in an error on Oracle and other database servers that do not allow the batch-execution of statements separated by semicolons, on databases that do allow batch execution, this type of attack allows the attacker to execute arbitrary commands against the database.

[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Demonstrative Examples › Example 3]

Notice the trailing pair of hyphens (--), which specifies to most database servers that the remainder of the statement is to be treated as a comment and not executed. In this case the comment character serves to remove the trailing single-quote left over from the modified query. On a database where comments are not allowed to be used in this way, the general attack could still be made effective using a trick similar to the one shown in the previous example.

If an attacker enters the string

*Example code (Attack):*

```
name'; DELETE FROM items; SELECT * FROM items WHERE 'a'='a
```

Then the following three valid statements will be created:

*Example code (Attack):*

```
SELECT * FROM items WHERE owner = 'wiley' AND itemname = 'name';
DELETE FROM items;
SELECT * FROM items WHERE 'a'='a';
```

One traditional approach to preventing SQL injection attacks is to handle them as an input validation problem and either accept only characters from an allowlist of safe values or identify and escape a denylist of potentially malicious values. Allowlists can be a very effective means of enforcing strict input validation rules, but parameterized SQL statements require less maintenance and can offer more guarantees with respect to security. As is almost always the case, denylisting is riddled with loopholes that make it ineffective at preventing SQL injection attacks. For example, attackers can:

[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Demonstrative Examples › Example 3]

- Target fields that are not quoted
- Find ways to bypass the need for certain escaped meta-characters
- Use stored procedures to hide the injected meta-characters.

Manually escaping characters in input to SQL queries can help, but it will not make your application secure from SQL injection attacks.

Another solution commonly proposed for dealing with SQL injection attacks is to use stored procedures. Although stored procedures prevent some types of SQL injection attacks, they do not protect against many others. For example, the following PL/SQL procedure is vulnerable to the same SQL injection attack shown in the first example.

*Example code (Bad, SQL):*

```sql
procedure get_item ( itm_cv IN OUT ItmCurTyp, usr in varchar2, itm in varchar2)
is open itm_cv for
' SELECT * FROM items WHERE ' || 'owner = '|| usr || ' AND itemname = ' || itm || ';
end get_item;
```

Stored procedures typically help prevent SQL injection attacks by limiting the types of statements that can be passed to their parameters. However, there are many ways around the limitations and many interesting statements that can still be passed to stored procedures. Again, stored procedures can prevent some exploits, but they will not make your application secure against SQL injection attacks.

### Example 4
[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Demonstrative Examples › Example 4]

MS SQL has a built-in function that enables shell command execution. An SQL injection in such a context could be disastrous. For example, a query of the form:

*Example code (Bad, SQL):*

```sql
SELECT ITEM,PRICE FROM PRODUCT WHERE ITEM_CATEGORY='$user_input' ORDER BY PRICE
```

Where $user_input is taken from an untrusted source.

If the user provides the string:

*Example code (Attack):*

```
'; exec master..xp_cmdshell 'dir' --
```

The query will take the following form:

*Example code (Attack):*

```
SELECT ITEM,PRICE FROM PRODUCT WHERE ITEM_CATEGORY=''; exec master..xp_cmdshell 'dir' --' ORDER BY PRICE
```

Now, this query can be broken down into:

1. a first SQL query: SELECT ITEM,PRICE FROM PRODUCT WHERE ITEM_CATEGORY='';
2. a second SQL query, which executes the dir command in the shell: exec master..xp_cmdshell 'dir'
3. an MS SQL comment: --' ORDER BY PRICE

[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Demonstrative Examples › Example 4]

As can be seen, the malicious input changes the semantics of the query into a query, a shell command execution and a comment.

### Example 5
[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Demonstrative Examples › Example 5]

This code intends to print a message summary given the message ID.

*Example code (Bad, PHP):*

```php
$id = $_COOKIE["mid"];
mysql_query("SELECT MessageID, Subject FROM messages WHERE MessageID = '$id'");
```

The programmer may have skipped any input validation on $id under the assumption that attackers cannot modify the cookie. However, this is easy to do with custom client code or even in the web browser.

While $id is wrapped in single quotes in the call to mysql_query(), an attacker could simply change the incoming mid cookie to:

*Example code (Attack):*

```
1432' or '1' = '1
```

This would produce the resulting query:

*Example code (Result):*

```
SELECT MessageID, Subject FROM messages WHERE MessageID = '1432' or '1' = '1'
```

Not only will this retrieve message number 1432, it will retrieve all other messages.

[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Demonstrative Examples › Example 5]

In this case, the programmer could apply a simple modification to the code to eliminate the SQL injection:

*Example code (Good, PHP):*

```php
$id = intval($_COOKIE["mid"]);
mysql_query("SELECT MessageID, Subject FROM messages WHERE MessageID = '$id'");
```

However, if this code is intended to support multiple users with different message boxes, the code might also need an access control check (CWE-285) to ensure that the application user has the permission to see that message.

### Example 6
[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Demonstrative Examples › Example 6]

This example attempts to take a last name provided by a user and enter it into a database.

*Example code (Bad, Perl):*

```perl
$userKey = getUserID();
$name = getUserInput();

# ensure only letters, hyphens and apostrophe are allowed
$name = allowList($name, "^a-zA-z'-$");
$query = "INSERT INTO last_names VALUES('$userKey', '$name')";
```

While the programmer applies an allowlist to the user input, it has shortcomings. First of all, the user is still allowed to provide hyphens, which are used as comment structures in SQL. If a user specifies "--" then the remainder of the statement will be treated as a comment, which may bypass security logic. Furthermore, the allowlist permits the apostrophe, which is also a data / command separator in SQL. If a user supplies a name with an apostrophe, they may be able to alter the structure of the whole statement and even change control flow of the program, possibly accessing or modifying confidential information. In this situation, both the hyphen and apostrophe are legitimate characters for a last name and permitting them is required. Instead, a programmer may want to use a prepared statement or apply an encoding routine to the input to prevent any data / directive misinterpretations.

## Related Weaknesses
[CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') › Related Weaknesses]

- ChildOf CWE-943: Improper Neutralization of Special Elements in Data Query Logic
- ChildOf CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component

Related OWASP Cheat Sheets: SQL Injection Prevention Cheat Sheet, Query Parameterization Cheat Sheet
