# CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/78.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base
Also known as: Shell injection, Shell metacharacters, OS Command Injection

## Description
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Description]

The product constructs all or part of an OS command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended OS command before it is sent to a downstream component.

## Vulnerable Code Patterns
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Vulnerable Code Patterns]

Typical vulnerable code for CWE-78 (OS Command Injection), curated by this project (not MITRE text):
- Node.js: child_process.exec(`ping ${req.query.host}`)  exec() execSync() spawn(cmd, {shell: true})
- Python: os.system("ping " + host)  os.system  subprocess.run(cmd, shell=True)  subprocess.Popen shell=True  os.popen()
- Java: Runtime.getRuntime().exec("sh -c " + input)  Runtime.exec  new ProcessBuilder("bash", "-c", cmd)
- PHP: system($_GET['cmd'])  exec()  shell_exec()  passthru()  popen()  backticks `...$_GET...`
- C#: Process.Start("cmd.exe", "/c " + input)  Go: exec.Command("sh", "-c", userInput)  C: system(buf) popen()

Fix for CWE-78: Avoid the shell and call the library API where possible; otherwise use execFile/spawn/subprocess.run with an argument list (shell=False) and allowlist-validate every user-supplied argument.
See: OS Command Injection Defense Cheat Sheet, Injection Prevention Cheat Sheet.

## Common Consequences
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Common Consequences]

- Scope: Confidentiality, Integrity, Availability, Non-Repudiation; Impact: Execute Unauthorized Code or Commands, DoS: Crash, Exit, or Restart, Read Files or Directories, Modify Files or Directories, Read Application Data, Modify Application Data, Hide Activities. Attackers could execute unauthorized operating system commands, which could then be used to disable the product, or read and modify data for which the attacker does not have permissions to access directly. Since the targeted application is directly executing the commands instead of the attacker, any malicious activities may appear to come from the application or the application's owner.

## Potential Mitigations
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Potential Mitigations]

**Phase: Architecture and Design**

If at all possible, use library calls rather than external processes to recreate the desired functionality.

**Phase: Architecture and Design, Operation** (Strategy: Sandbox or Jail)

Run the code in a "jail" or similar sandbox environment that enforces strict boundaries between the process and the operating system. This may effectively restrict which files can be accessed in a particular directory or which commands can be executed by the software.

OS-level examples include the Unix chroot jail, AppArmor, and SELinux. In general, managed code may provide some protection. For example, java.io.FilePermission in the Java SecurityManager allows the software to specify restrictions on file operations.

This may not be a feasible solution, and it only limits the impact to the operating system; the rest of the application may still be subject to compromise.

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Potential Mitigations]

Be careful to avoid CWE-243 and other weaknesses related to jails.

Effectiveness: Limited

**Phase: Architecture and Design** (Strategy: Attack Surface Reduction)

For any data that will be used to generate a command to be executed, keep as much of that data out of external control as possible. For example, in web applications, this may require storing the data locally in the session's state instead of sending it out to the client in a hidden form field.

**Phase: Architecture and Design**

For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values would be submitted to the server.

**Phase: Architecture and Design** (Strategy: Libraries or Frameworks)

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Potential Mitigations]

Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid.

For example, consider using the ESAPI Encoding control [REF-45] or a similar tool, library, or framework. These will help the programmer encode outputs in a manner less prone to error.

**Phase: Implementation** (Strategy: Output Encoding)

While it is risky to use dynamically-generated query strings, code, or commands that mix control and data together, sometimes it may be unavoidable. Properly quote arguments and escape any special characters within those arguments. The most conservative approach is to escape or filter all characters that do not pass an extremely strict allowlist (such as everything that is not alphanumeric or white space). If some special characters are still needed, such as white space, wrap each argument in quotes after the escaping/filtering step. Be careful of argument injection (CWE-88).

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Potential Mitigations]

**Phase: Implementation**

If the program to be executed allows arguments to be specified within an input file or from standard input, then consider using that mode to pass arguments instead of the command line.

**Phase: Architecture and Design** (Strategy: Parameterization)

If available, use structured mechanisms that automatically enforce the separation between data and code. These mechanisms may be able to provide the relevant quoting, encoding, and validation automatically, instead of relying on the developer to provide this capability at every point where output is generated.

Some languages offer multiple functions that can be used to invoke commands. Where possible, identify any function that invokes a command shell using a single string, and replace it with a function that requires individual arguments. These functions typically perform appropriate quoting and filtering of arguments. For example, in C, the system() function accepts a string that contains the entire command to be executed, whereas execl(), execve(), and others require an array of strings, one for each argument. In Windows, CreateProcess() only accepts one command at a time. In Perl, if system() is provided with an array of arguments, then it will quote each of the arguments.

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Potential Mitigations]

**Phase: Implementation** (Strategy: Input Validation)

Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does.

When performing input validation, consider all potentially relevant properties, including length, type of input, the full range of acceptable values, missing or extra inputs, syntax, consistency across related fields, and conformance to business rules. As an example of business rule logic, "boat" may be syntactically valid because it only contains alphanumeric characters, but it is not valid if the input is only expected to contain colors such as "red" or "blue."

Do not rely exclusively on looking for malicious or malformed inputs. This is likely to miss at least one undesirable input, especially if the code's environment changes. This can give attackers enough room to bypass the intended validation. However, denylists can be useful for detecting potential attacks or determining which inputs are so malformed that they should be rejected outright.

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Potential Mitigations]

When constructing OS command strings, use stringent allowlists that limit the character set based on the expected value of the parameter in the request. This will indirectly limit the scope of an attack, but this technique is less important than proper output encoding and escaping.

Note that proper output encoding, escaping, and quoting is the most effective solution for preventing OS command injection, although input validation may provide some defense-in-depth. This is because it effectively limits what will appear in output. Input validation will not always prevent OS command injection, especially if you are required to support free-form text fields that could contain arbitrary characters. For example, when invoking a mail program, you might need to allow the subject field to contain otherwise-dangerous inputs like ";" and ">" characters, which would need to be escaped or otherwise handled. In this case, stripping the character might reduce the risk of OS command injection, but it would produce incorrect behavior because the subject field would not be recorded as the user intended. This might seem to be a minor inconvenience, but it could be more important when the program relies on well-structured subject lines in order to pass messages to other components.

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Potential Mitigations]

Even if you make a mistake in your validation (such as forgetting one out of 100 input fields), appropriate encoding is still likely to protect you from injection-based attacks. As long as it is not done in isolation, input validation is still a useful technique, since it may significantly reduce your attack surface, allow you to detect some attacks, and provide other security benefits that proper encoding does not address.

**Phase: Architecture and Design** (Strategy: Enforcement by Conversion)

When the set of acceptable objects, such as filenames or URLs, is limited or known, create a mapping from a set of fixed input values (such as numeric IDs) to the actual filenames or URLs, and reject all other inputs.

**Phase: Operation** (Strategy: Compilation or Build Hardening)

Run the code in an environment that performs automatic taint propagation and prevents any command execution that uses tainted variables, such as Perl's "-T" switch. This will force the program to perform validation steps that remove the taint, although you must be careful to correctly validate your inputs so that you do not accidentally mark dangerous inputs as untainted (see CWE-183 and CWE-184).

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Potential Mitigations]

**Phase: Operation** (Strategy: Environment Hardening)

Run the code in an environment that performs automatic taint propagation and prevents any command execution that uses tainted variables, such as Perl's "-T" switch. This will force the program to perform validation steps that remove the taint, although you must be careful to correctly validate your inputs so that you do not accidentally mark dangerous inputs as untainted (see CWE-183 and CWE-184).

**Phase: Implementation**

Ensure that error messages only contain minimal details that are useful to the intended audience and no one else. The messages need to strike the balance between being too cryptic (which can confuse users) or being too detailed (which may reveal more than intended). The messages should not reveal the methods that were used to determine the error. Attackers can use detailed information to refine or optimize their original attack, thereby increasing their chances of success.

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Potential Mitigations]

If errors must be captured in some detail, record them in log messages, but consider what could occur if the log messages can be viewed by attackers. Highly sensitive information such as passwords should never be saved to log files.

Avoid inconsistent messaging that might accidentally tip off an attacker about internal state, such as whether a user account exists or not.

In the context of OS Command Injection, error information passed back to the user might reveal whether an OS command is being executed and possibly which command is being used.

**Phase: Operation** (Strategy: Sandbox or Jail)

Use runtime policy enforcement to create an allowlist of allowable commands, then prevent use of any command that does not appear in the allowlist. Technologies such as AppArmor are available to do this.

**Phase: Operation** (Strategy: Firewall)

Use an application firewall that can detect attacks against this weakness. It can be beneficial in cases in which the code cannot be fixed (because it is controlled by a third party), as an emergency prevention measure while more comprehensive software assurance measures are applied, or to provide defense in depth [REF-1481].

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Potential Mitigations]

Effectiveness: Moderate

**Phase: Architecture and Design, Operation** (Strategy: Environment Hardening)

Run your code using the lowest privileges that are required to accomplish the necessary tasks [REF-76]. If possible, create isolated accounts with limited privileges that are only used for a single task. That way, a successful attack will not immediately give the attacker access to the rest of the software or its environment. For example, database applications rarely need to run as the database administrator, especially in day-to-day operations.

**Phase: Operation, Implementation** (Strategy: Environment Hardening)

When using PHP, configure the application so that it does not use register_globals. During implementation, develop the application so that it does not rely on this feature, but be wary of implementing a register_globals emulation that is subject to weaknesses such as CWE-95, CWE-621, and similar issues.

## Demonstrative Examples
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples]

### Example 1
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples › Example 1]

This example code intends to take the name of a user and list the contents of that user's home directory. It is subject to the first variant of OS command injection.

*Example code (Bad, PHP):*

```php
$userName = $_POST["user"];
$command = 'ls -l /home/' . $userName;
system($command);
```

The $userName variable is not checked for malicious input. An attacker could set the $userName variable to an arbitrary OS command such as:

*Example code (Attack):*

```
;rm -rf /
```

Which would result in $command being:

*Example code (Result):*

```
ls -l /home/;rm -rf /
```

Since the semi-colon is a command separator in Unix, the OS would first execute the ls command, then the rm command, deleting the entire file system.

Also note that this example code is vulnerable to Path Traversal (CWE-22) and Untrusted Search Path (CWE-426) attacks.

### Example 2
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples › Example 2]

The following simple program accepts a filename as a command line argument and displays the contents of the file back to the user. The program is installed setuid root because it is intended for use as a learning tool to allow system administrators in-training to inspect privileged system files without giving them the ability to modify them or damage the system.

*Example code (Bad, C):*

```c
int main(int argc, char** argv) {
    char cmd[CMD_MAX] = "/usr/bin/cat ";
    strcat(cmd, argv[1]);
    system(cmd);
}
```

Because the program runs with root privileges, the call to system() also executes with root privileges. If a user specifies a standard filename, the call works as expected. However, if an attacker passes a string of the form ";rm -rf /", then the call to system() fails to execute cat due to a lack of arguments and then plows on to recursively delete the contents of the root partition.

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples › Example 2]

Note that if argv[1] is a very long argument, then this issue might also be subject to a buffer overflow (CWE-120).

### Example 3
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples › Example 3]

This example is a web application that intends to perform a DNS lookup of a user-supplied domain name. It is subject to the first variant of OS command injection.

*Example code (Bad, Perl):*

```perl
use CGI qw(:standard);
$name = param('name');
$nslookup = "/path/to/nslookup";
print header;
if (open($fh, "$nslookup $name|")) {
    while (<$fh>) {
        print escapeHTML($_);
        print "<br>\n";
    }
    close($fh);
}
```

Suppose an attacker provides a domain name like this:

*Example code (Attack):*

```
cwe.mitre.org%20%3B%20/bin/ls%20-l
```

The "%3B" sequence decodes to the ";" character, and the %20 decodes to a space. The open() statement would then process a string like this:

*Example code (Result):*

```
/path/to/nslookup cwe.mitre.org ; /bin/ls -l
```

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples › Example 3]

As a result, the attacker executes the "/bin/ls -l" command and gets a list of all the files in the program's working directory. The input could be replaced with much more dangerous commands, such as installing a malicious program on the server.

### Example 4
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples › Example 4]

The example below reads the name of a shell script to execute from the system properties. It is subject to the second variant of OS command injection.

*Example code (Bad, Java):*

```java
String script = System.getProperty("SCRIPTNAME");
if (script != null)
    System.exec(script);
```

If an attacker has control over this property, then they could modify the property to point to a dangerous program.

### Example 5
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples › Example 5]

In the example below, a method is used to transform geographic coordinates from latitude and longitude format to UTM format. The method gets the input coordinates from a user through a HTTP request and executes a program local to the application server that performs the transformation. The method passes the latitude and longitude coordinates as a command-line option to the external program and will perform some processing to retrieve the results of the transformation and return the resulting UTM coordinates.

*Example code (Bad, Java):*

```java
public String coordinateTransformLatLonToUTM(String coordinates)
{
    String utmCoords = null;
    try {
        String latlonCoords = coordinates;
        Runtime rt = Runtime.getRuntime();
        Process exec = rt.exec("cmd.exe /C latlon2utm.exe -" + latlonCoords);
        // process results of coordinate transform

        // ...
    }
    catch(Exception e) {...}
    return utmCoords;
}
```

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples › Example 5]

However, the method does not verify that the contents of the coordinates input parameter includes only correctly-formatted latitude and longitude coordinates. If the input coordinates were not validated prior to the call to this method, a malicious user could execute another program local to the application server by appending '&' followed by the command for another program to the end of the coordinate string. The '&' instructs the Windows operating system to execute another program.

### Example 6
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples › Example 6]

The following code is from an administrative web application designed to allow users to kick off a backup of an Oracle database using a batch-file wrapper around the rman utility and then run a cleanup.bat script to delete some temporary files. The script rmanDB.bat accepts a single command line parameter, which specifies what type of backup to perform. Because access to the database is restricted, the application runs the backup as a privileged user.

*Example code (Bad, Java):*

```java
...
String btype = request.getParameter("backuptype");
String cmd = new String("cmd.exe /K \"
    c:\\util\\rmanDB.bat "
    +btype+
    "&&c:\\utl\\cleanup.bat\"")

System.Runtime.getRuntime().exec(cmd);
...
```

The problem here is that the program does not do any validation on the backuptype parameter read from the user. Typically the Runtime.exec() function will not execute multiple commands, but in this case the program first runs the cmd.exe shell in order to run multiple commands with a single call to Runtime.exec(). Once the shell is invoked, it will happily execute multiple commands separated by two ampersands. If an attacker passes a string of the form "& del c:\\dbms\\*.*", then the application will execute this command along with the others specified by the program. Because of the nature of the application, it runs with the privileges necessary to interact with the database, which means whatever command the attacker injects will run with those privileges as well.

### Example 7
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples › Example 7]

The following code is a wrapper around the UNIX command cat which prints the contents of a file to standard out. It is also injectable:

*Example code (Bad, C):*

```c
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {

    char cat[] = "cat ";
    char *command;
    size_t commandLength;

    commandLength = strlen(cat) + strlen(argv[1]) + 1;
    command = (char *) malloc(commandLength);
    strncpy(command, cat, commandLength);
    strncat(command, argv[1], (commandLength - strlen(cat)) );

    system(command);
    return (0);
}
```

Used normally, the output is simply the contents of the file requested, such as Story.txt:

*Example code (Informative):*

```
./catWrapper Story.txt
```

*Example code (Result):*

```
				 When last we left our heroes...
```

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples › Example 7]

However, if the provided argument includes a semicolon and another command, such as:

*Example code (Attack):*

```
Story.txt; ls
```

Then the "ls" command is executed by catWrapper with no complaint:

*Example code (Result):*

```
./catWrapper Story.txt; ls
```

Two commands would then be executed: catWrapper, then ls. The result might look like:

*Example code (Result):*

```
When last we left our heroes...
				  Story.txt
				  SensitiveFile.txt
				  PrivateData.db
				  a.out*
```

If catWrapper had been set to have a higher privilege level than the standard user, arbitrary commands could be executed with that higher privilege.

### Example 8
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples › Example 8]

This example takes user input, passes it through an encoding scheme, then lists the contents of the user's home directory based on the user name.

*Example code (Bad, Perl):*

```perl
sub GetUntrustedInput {
    return($ARGV[0]);
}

sub encode {
    my($str) = @_;
    $str =~ s/\&/\&amp;/gs;
    $str =~ s/\"/\&quot;/gs;
    $str =~ s/\'/\&apos;/gs;
    $str =~ s/\</\&lt;/gs;
    $str =~ s/\>/\&gt;/gs;
    return($str);
}

sub doit {
    my $uname = encode(GetUntrustedInput("username"));
    print "<b>Welcome, $uname!</b><p>\n";
    system("cd /home/$uname; /bin/ls -l");
}
```

The programmer attempts to encode dangerous characters, however the denylist for encoding is incomplete (CWE-184) and an attacker can still pass a semicolon, resulting in a chain with OS command injection (CWE-78).

[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Demonstrative Examples › Example 8]

Additionally, the encoding routine is used inappropriately with command execution. An attacker doesn't even need to insert their own semicolon. The attacker can instead leverage the encoding routine to provide the semicolon to separate the commands. If an attacker supplies a string of the form:

*Example code (Attack):*

```
' pwd
```

then the program will encode the apostrophe and insert the semicolon, which functions as a command separator when passed to the system function. This allows the attacker to complete the command injection.

## Related Weaknesses
[CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') › Related Weaknesses]

- ChildOf CWE-77: Improper Neutralization of Special Elements used in a Command
- ChildOf CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component
- CanAlsoBe CWE-88: Improper Neutralization of Argument Delimiters in a Command

Related OWASP Cheat Sheets: OS Command Injection Defense Cheat Sheet
