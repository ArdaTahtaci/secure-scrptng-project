# CWE-209: Generation of Error Message Containing Sensitive Information
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/209.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base

## Description
[CWE-209: Generation of Error Message Containing Sensitive Information › Description]

The product generates an error message that includes sensitive information about its environment, users, or associated data.

## Vulnerable Code Patterns
[CWE-209: Generation of Error Message Containing Sensitive Information › Vulnerable Code Patterns]

Typical vulnerable code for CWE-209 (Generation of Error Message Containing Sensitive Information), curated by this project (not MITRE text):
- Express: res.status(500).send(err.stack)  res.send(err.message)  res.json({ error: err })  err.stack
- Python: except Exception as e: return str(e), 500  traceback.format_exc() in response  app.run(debug=True)  DEBUG = True
- Java: e.printStackTrace(response.getWriter())  printStackTrace  response.getWriter().println(e.getMessage())
- PHP: echo mysqli_error($conn)  die(mysql_error())  display_errors=On  $e->getMessage() echoed
- C#: customErrors mode="Off"  app.UseDeveloperExceptionPage() in production  ex.ToString() returned
- SQL errors, file paths, stack traces, versions or config values returned to client

Fix for CWE-209: Return generic error messages (with an error ID if needed) to clients, log full details server-side only, use a global exception handler, and disable debug/developer error pages in production.
See: Error Handling Cheat Sheet, Logging Cheat Sheet.

## Common Consequences
[CWE-209: Generation of Error Message Containing Sensitive Information › Common Consequences]

- Scope: Confidentiality; Impact: Read Application Data. Often this will either reveal sensitive information which may be used to launch another, more focused attack or disclose private information stored in the server. For example, an attempt to exploit a path traversal weakness (CWE-22) might yield the full pathname of the installed application. In turn, this could be used to select the proper number of ".." sequences to navigate to the targeted file. An attack using SQL injection (CWE-89) might not initially succeed, but an error message could reveal the malformed query, which would expose query logic and possibly even passwords or other sensitive information used within the query.

## Potential Mitigations
[CWE-209: Generation of Error Message Containing Sensitive Information › Potential Mitigations]

**Phase: Implementation**

Ensure that error messages only contain minimal details that are useful to the intended audience and no one else. The messages need to strike the balance between being too cryptic (which can confuse users) or being too detailed (which may reveal more than intended). The messages should not reveal the methods that were used to determine the error. Attackers can use detailed information to refine or optimize their original attack, thereby increasing their chances of success.

If errors must be captured in some detail, record them in log messages, but consider what could occur if the log messages can be viewed by attackers. Highly sensitive information such as passwords should never be saved to log files.

Avoid inconsistent messaging that might accidentally tip off an attacker about internal state, such as whether a user account exists or not.

[CWE-209: Generation of Error Message Containing Sensitive Information › Potential Mitigations]

**Phase: Implementation**

Handle exceptions internally and do not display errors containing potentially sensitive information to a user.

**Phase: Implementation** (Strategy: Attack Surface Reduction)

Use naming conventions and strong types to make it easier to spot when sensitive data is being used. When creating structures, objects, or other complex entities, separate the sensitive and non-sensitive data as much as possible.

Effectiveness: Defense in Depth

**Phase: Implementation, Build and Compilation** (Strategy: Compilation or Build Hardening)

Debugging information should not make its way into a production release.

**Phase: Implementation, Build and Compilation** (Strategy: Environment Hardening)

Debugging information should not make its way into a production release.

**Phase: System Configuration**

Where available, configure the environment to use less verbose error messages. For example, in PHP, disable the display_errors setting during configuration, or at runtime using the error_reporting() function.

[CWE-209: Generation of Error Message Containing Sensitive Information › Potential Mitigations]

**Phase: System Configuration**

Create default error pages or messages that do not leak any information.

## Demonstrative Examples
[CWE-209: Generation of Error Message Containing Sensitive Information › Demonstrative Examples]

### Example 1
[CWE-209: Generation of Error Message Containing Sensitive Information › Demonstrative Examples › Example 1]

In the following example, sensitive information might be printed depending on the exception that occurs.

*Example code (Bad, Java):*

```java
try {
    /.../
}
catch (Exception e) {
    System.out.println(e);
}
```

If an exception related to SQL is handled by the catch, then the output might contain sensitive information such as SQL query structure or private information. If this output is redirected to a web user, this may represent a security problem.

### Example 2
[CWE-209: Generation of Error Message Containing Sensitive Information › Demonstrative Examples › Example 2]

This code tries to open a database connection, and prints any exceptions that occur.

*Example code (Bad, PHP):*

```php
try {
    openDbConnection();
}
//print exception message that includes exception message and configuration file location
catch (Exception $e) {
    echo 'Caught exception: ', $e->getMessage(), '\n';
    echo 'Check credentials in config file at: ', $Mysql_config_location, '\n';
}
```

If an exception occurs, the printed message exposes the location of the configuration file the script is using. An attacker can use this information to target the configuration file (perhaps exploiting a Path Traversal weakness). If the file can be read, the attacker could gain credentials for accessing the database. The attacker may also be able to replace the file with a malicious one, causing the application to use an arbitrary database.

### Example 3
[CWE-209: Generation of Error Message Containing Sensitive Information › Demonstrative Examples › Example 3]

The following code generates an error message that leaks the full pathname of the configuration file.

*Example code (Bad, Perl):*

```perl
$ConfigDir = "/home/myprog/config";
$uname = GetUserInput("username");

# avoid CWE-22, CWE-78, others.
ExitError("Bad hacker!") if ($uname !~ /^\w+$/);
$file = "$ConfigDir/$uname.txt";
if (! (-e $file)) {
    ExitError("Error: $file does not exist");
}
...
```

If this code is running on a server, such as a web application, then the person making the request should not know what the full pathname of the configuration directory is. By submitting a username that does not produce a $file that exists, an attacker could get this pathname. It could then be used to exploit path traversal or symbolic link following problems that may exist elsewhere in the application.

### Example 4
[CWE-209: Generation of Error Message Containing Sensitive Information › Demonstrative Examples › Example 4]

In the example below, the method getUserBankAccount retrieves a bank account object from a database using the supplied username and account number to query the database. If an SQLException is raised when querying the database, an error message is created and output to a log file.

*Example code (Bad, Java):*

```java
public BankAccount getUserBankAccount(String username, String accountNumber) {
    BankAccount userAccount = null;
    String query = null;
    try {
        if (isAuthorizedUser(username)) {
            query = "SELECT * FROM accounts WHERE owner = "
            + username + " AND accountID = " + accountNumber;
            DatabaseManager dbManager = new DatabaseManager();
            Connection conn = dbManager.getConnection();
            Statement stmt = conn.createStatement();
            ResultSet queryResult = stmt.executeQuery(query);
            userAccount = (BankAccount)queryResult.getObject(accountNumber);
        }
    } catch (SQLException ex) {
        String logMessage = "Unable to retrieve account information from database,\nquery: " + query;
        Logger.getLogger(BankManager.class.getName()).log(Level.SEVERE, logMessage, ex);
    }
    return userAccount;
}
```

[CWE-209: Generation of Error Message Containing Sensitive Information › Demonstrative Examples › Example 4]

The error message that is created includes information about the database query that may contain sensitive information about the database or query logic. In this case, the error message will expose the table name and column names used in the database. This data could be used to simplify other attacks, such as SQL injection (CWE-89) to directly access the database.

## Related Weaknesses
[CWE-209: Generation of Error Message Containing Sensitive Information › Related Weaknesses]

- ChildOf CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
- ChildOf CWE-755: Improper Handling of Exceptional Conditions

Related OWASP Cheat Sheets: Error Handling Cheat Sheet
