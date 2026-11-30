# CWE-532: Insertion of Sensitive Information into Log File
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/532.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base

## Description
[CWE-532: Insertion of Sensitive Information into Log File › Description]

The product writes sensitive information to a log file.

## Vulnerable Code Patterns
[CWE-532: Insertion of Sensitive Information into Log File › Vulnerable Code Patterns]

Typical vulnerable code for CWE-532 (Insertion of Sensitive Information into Log File), curated by this project (not MITRE text):
- Python: logging.info(f"Login {username} password={password}")  logger.debug(request.form)  print(token)
- Node.js: console.log(req.body)  console.log('token', token)  logger.info(JSON.stringify(req.headers))  Authorization header logged
- Java: log.info("User " + user + " password " + password)  logger.debug(request.getParameterMap())
- PHP: error_log(print_r($_POST, true))  error_log("pwd: " . $password)
- C#: _logger.LogInformation("Card {Card}", cardNumber)  logging connection strings, API keys, session IDs
- Logging full request bodies, credit card numbers, SSNs, JWTs, cookies, or exception objects with secrets

Fix for CWE-532: Never log passwords, tokens, session IDs, keys or sensitive personal data; log only needed fields, mask or redact sensitive values centrally, and protect log storage access.
See: Logging Cheat Sheet.

## Common Consequences
[CWE-532: Insertion of Sensitive Information into Log File › Common Consequences]

- Scope: Confidentiality; Impact: Read Application Data. Logging sensitive user data, full path names, or system information often provides attackers with an additional, less-protected path to acquiring the information.

## Potential Mitigations
[CWE-532: Insertion of Sensitive Information into Log File › Potential Mitigations]

**Phase: Architecture and Design, Implementation**

Consider seriously the sensitivity of the information written into log files. Do not write secrets into the log files.

**Phase: Distribution**

Remove debug log files before deploying the application into production.

**Phase: Operation**

Protect log files against unauthorized read/write.

**Phase: Implementation**

Adjust configurations appropriately when software is transitioned from a debug state to production.

## Demonstrative Examples
[CWE-532: Insertion of Sensitive Information into Log File › Demonstrative Examples]

### Example 1
[CWE-532: Insertion of Sensitive Information into Log File › Demonstrative Examples › Example 1]

In the following code snippet, a user's full name and credit card number are written to a log file.

*Example code (Bad, Java):*

```java
logger.info("Username: " + usernme + ", CCN: " + ccn);
```

### Example 2
[CWE-532: Insertion of Sensitive Information into Log File › Demonstrative Examples › Example 2]

This code stores location information about the current user:

*Example code (Bad, Java):*

```java
locationClient = new LocationClient(this, this, this);
locationClient.connect();
currentUser.setLocation(locationClient.getLastLocation());
...

catch (Exception e) {
    AlertDialog.Builder builder = new AlertDialog.Builder(this);
    builder.setMessage("Sorry, this application has experienced an error.");
    AlertDialog alert = builder.create();
    alert.show();
    Log.e("ExampleActivity", "Caught exception: " + e + " While on User:" + User.toString());
}
```

When the application encounters an exception it will write the user object to the log. Because the user object contains location information, the user's location is also written to the log.

### Example 3
[CWE-532: Insertion of Sensitive Information into Log File › Demonstrative Examples › Example 3]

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

[CWE-532: Insertion of Sensitive Information into Log File › Demonstrative Examples › Example 3]

The error message that is created includes information about the database query that may contain sensitive information about the database or query logic. In this case, the error message will expose the table name and column names used in the database. This data could be used to simplify other attacks, such as SQL injection (CWE-89) to directly access the database.

## Related Weaknesses
[CWE-532: Insertion of Sensitive Information into Log File › Related Weaknesses]

- ChildOf CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory
- ChildOf CWE-200: Exposure of Sensitive Information to an Unauthorized Actor

Related OWASP Cheat Sheets: Logging Cheat Sheet
