# CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/200.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Class
Also known as: Information Disclosure, Information Leak

## Description
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Description]

The product exposes sensitive information to an actor that is not explicitly authorized to have access to that information.

## Vulnerable Code Patterns
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Vulnerable Code Patterns]

Typical vulnerable code for CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor), curated by this project (not MITRE text):
- Express: res.json(user)  returns password hash, tokens, internal fields  User.find() without select / projection
- Django/DRF: fields = '__all__' in ModelSerializer  serializers exposing password, ssn, api_key
- Flask: return jsonify(user.__dict__)  jsonify  debug=True  app.run(debug=True) exposes Werkzeug debugger
- Java: returning JPA @Entity directly from @RestController  missing @JsonIgnore on password
- Secrets in source or responses: API_KEY = "..." committed  .env  .git exposed  verbose Server / X-Powered-By headers
- PHP: phpinfo()  display_errors = On  directory listing  user enumeration via different login messages

Fix for CWE-200: Return only the fields a caller needs using explicit DTOs/allowlisted serializers, enforce authorization on data access, keep secrets out of code and responses, and disable debug output in production.
See: Error Handling Cheat Sheet, Secrets Management Cheat Sheet, REST Security Cheat Sheet.

## Common Consequences
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Common Consequences]

- Scope: Confidentiality; Impact: Read Application Data

## Potential Mitigations
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Potential Mitigations]

**Phase: Architecture and Design** (Strategy: Separation of Privilege)

Compartmentalize the system to have "safe" areas where trust boundaries can be unambiguously drawn. Do not allow sensitive data to go outside of the trust boundary and always be careful when interfacing with a compartment outside of the safe area.

Ensure that appropriate compartmentalization is built into the system design, and the compartmentalization allows for and reinforces privilege separation functionality. Architects and designers should rely on the principle of least privilege to decide the appropriate time to use privileges and the time to drop privileges.

## Demonstrative Examples
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Demonstrative Examples]

### Example 1
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Demonstrative Examples › Example 1]

The following code checks validity of the supplied username and password and notifies the user of a successful or failed login.

*Example code (Bad, Perl):*

```perl
my $username=param('username');
my $password=param('password');

if (IsValidUsername($username) == 1)
{
    if (IsValidPassword($username, $password) == 1)
    {
        print "Login Successful";
    }
    else
    {
        print "Login Failed - incorrect password";
    }
}
else
{
    print "Login Failed - unknown username";
}
```

In the above code, there are different messages for when an incorrect username is supplied, versus when the username is correct but the password is wrong. This difference enables a potential attacker to understand the state of the login function, and could allow an attacker to discover a valid username by trying different values until the incorrect password message is returned. In essence, this makes it easier for an attacker to obtain half of the necessary authentication credentials.

[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Demonstrative Examples › Example 1]

While this type of information may be helpful to a user, it is also useful to a potential attacker. In the above example, the message for both failed cases should be the same, such as:

*Example code (Result):*

```
"Login Failed - incorrect username or password"
```

### Example 2
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Demonstrative Examples › Example 2]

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
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Demonstrative Examples › Example 3]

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

[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Demonstrative Examples › Example 3]

The error message that is created includes information about the database query that may contain sensitive information about the database or query logic. In this case, the error message will expose the table name and column names used in the database. This data could be used to simplify other attacks, such as SQL injection (CWE-89) to directly access the database.

### Example 4
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Demonstrative Examples › Example 4]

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

### Example 5
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Demonstrative Examples › Example 5]

The following is an actual MySQL error statement:

*Example code (Result, SQL):*

```sql
Warning: mysql_pconnect(): Access denied for user: 'root@localhost' (Using password: N1nj4) in /usr/local/www/wi-data/includes/database.inc on line 4
```

The error clearly exposes the database credentials.

### Example 6
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Demonstrative Examples › Example 6]

This code displays some information on a web page.

*Example code (Bad, JSP):*

```jsp
Social Security Number: <%= ssn %></br>Credit Card Number: <%= ccn %>
```

The code displays a user's credit card and social security numbers, even though they aren't absolutely necessary.

### Example 7
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Demonstrative Examples › Example 7]

The following program changes its behavior based on a debug flag.

*Example code (Bad, JSP):*

```jsp
<% if (Boolean.getBoolean("debugEnabled")) {
    %>
    User account number: <%= acctNo %>
    <%
    } %>
```

The code writes sensitive debug information to the client browser if the "debugEnabled" flag is set to true .

### Example 8
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Demonstrative Examples › Example 8]

This code uses location to determine the user's current US State location.

First the application must declare that it requires the ACCESS_FINE_LOCATION permission in the application's manifest.xml:

*Example code (Bad, XML):*

```xml
<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"/>
```

During execution, a call to getLastLocation() will return a location based on the application's location permissions. In this case the application has permission for the most accurate location possible:

*Example code (Bad, Java):*

```java
locationClient = new LocationClient(this, this, this);
locationClient.connect();
Location userCurrLocation;
userCurrLocation = locationClient.getLastLocation();
deriveStateFromCoords(userCurrLocation);
```

While the application needs this information, it does not need to use the ACCESS_FINE_LOCATION permission, as the ACCESS_COARSE_LOCATION permission will be sufficient to identify which US state the user is in.

## Related Weaknesses
[CWE-200: Exposure of Sensitive Information to an Unauthorized Actor › Related Weaknesses]

- ChildOf CWE-668: Exposure of Resource to Wrong Sphere
