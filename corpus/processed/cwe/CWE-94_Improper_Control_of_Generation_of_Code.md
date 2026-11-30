# CWE-94: Improper Control of Generation of Code
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/94.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base
Also known as: Code Injection

## Description
[CWE-94: Improper Control of Generation of Code › Description]

The product constructs all or part of a code segment using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the syntax or behavior of the intended code segment.

## Vulnerable Code Patterns
[CWE-94: Improper Control of Generation of Code › Vulnerable Code Patterns]

Typical vulnerable code for CWE-94 (Code Injection), curated by this project (not MITRE text):
- Python: eval(request.args['expr'])  eval  exec(user_code)  compile()  __import__(name)
- Node.js: eval(req.body.code)  new Function(userInput)  vm.runInNewContext(code)  setTimeout("string" + input)
- PHP: eval($_POST['code'])  assert($input)  create_function()  preg_replace with /e  include($_GET['page'])
- Java: ScriptEngine.eval(userScript)  ScriptEngineManager  SpEL parser.parseExpression(input)  OGNL/EL injection
- Templates: render_template_string(user_template)  Jinja2 Template(user_input).render()  server-side template injection
- Ruby: eval(params[:x])  instance_eval  send(params[:method])

Fix for CWE-94: Never evaluate user-supplied code or templates; replace eval/exec with safe parsers (e.g. ast.literal_eval, JSON.parse) or allowlisted dispatch tables, and keep user data out of template source.
See: Injection Prevention Cheat Sheet, Input Validation Cheat Sheet.

## Common Consequences
[CWE-94: Improper Control of Generation of Code › Common Consequences]

- Scope: Access Control; Impact: Bypass Protection Mechanism. In some cases, injectable code controls authentication; this may lead to a remote vulnerability.
- Scope: Access Control; Impact: Gain Privileges or Assume Identity. Injected code can access resources that the attacker is directly prevented from accessing.
- Scope: Integrity, Confidentiality, Availability; Impact: Execute Unauthorized Code or Commands. When a product allows a user's input to contain code syntax, it might be possible for an attacker to craft the code in such a way that it will alter the intended control flow of the product. As a result, code injection can often result in the execution of arbitrary code. Code injection attacks can also lead to loss of data integrity in nearly all cases, since the control-plane data injected is always incidental to data recall or writing.
- Scope: Non-Repudiation; Impact: Hide Activities. Often the actions performed by injected control code are unlogged.

## Potential Mitigations
[CWE-94: Improper Control of Generation of Code › Potential Mitigations]

**Phase: Architecture and Design** (Strategy: Refactoring)

Refactor your program so that you do not have to dynamically generate code.

**Phase: Architecture and Design**

Run your code in a "jail" or similar sandbox environment that enforces strict boundaries between the process and the operating system. This may effectively restrict which code can be executed by your product.

Examples include the Unix chroot jail and AppArmor. In general, managed code may provide some protection.

This may not be a feasible solution, and it only limits the impact to the operating system; the rest of your application may still be subject to compromise.

Be careful to avoid CWE-243 and other weaknesses related to jails.

**Phase: Implementation** (Strategy: Input Validation)

Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does.

[CWE-94: Improper Control of Generation of Code › Potential Mitigations]

When performing input validation, consider all potentially relevant properties, including length, type of input, the full range of acceptable values, missing or extra inputs, syntax, consistency across related fields, and conformance to business rules. As an example of business rule logic, "boat" may be syntactically valid because it only contains alphanumeric characters, but it is not valid if the input is only expected to contain colors such as "red" or "blue."

Do not rely exclusively on looking for malicious or malformed inputs. This is likely to miss at least one undesirable input, especially if the code's environment changes. This can give attackers enough room to bypass the intended validation. However, denylists can be useful for detecting potential attacks or determining which inputs are so malformed that they should be rejected outright.

To reduce the likelihood of code injection, use stringent allowlists that limit which constructs are allowed. If you are dynamically constructing code that invokes a function, then verifying that the input is alphanumeric might be insufficient. An attacker might still be able to reference a dangerous function that you did not intend to allow, such as system(), exec(), or exit().

[CWE-94: Improper Control of Generation of Code › Potential Mitigations]

**Phase: Testing**

Use dynamic tools and techniques that interact with the product using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The product's operation may slow down, but it should not become unstable, crash, or generate incorrect results.

**Phase: Operation** (Strategy: Compilation or Build Hardening)

Run the code in an environment that performs automatic taint propagation and prevents any command execution that uses tainted variables, such as Perl's "-T" switch. This will force the program to perform validation steps that remove the taint, although you must be careful to correctly validate your inputs so that you do not accidentally mark dangerous inputs as untainted (see CWE-183 and CWE-184).

**Phase: Operation** (Strategy: Environment Hardening)

Run the code in an environment that performs automatic taint propagation and prevents any command execution that uses tainted variables, such as Perl's "-T" switch. This will force the program to perform validation steps that remove the taint, although you must be careful to correctly validate your inputs so that you do not accidentally mark dangerous inputs as untainted (see CWE-183 and CWE-184).

[CWE-94: Improper Control of Generation of Code › Potential Mitigations]

**Phase: Implementation**

For Python programs, it is frequently encouraged to use the ast.literal_eval() function instead of eval, since it is intentionally designed to avoid executing code. However, an adversary could still cause excessive memory or stack consumption via deeply nested structures [REF-1372], so the python documentation discourages use of ast.literal_eval() on untrusted data [REF-1373].

Effectiveness: Discouraged Common Practice

## Demonstrative Examples
[CWE-94: Improper Control of Generation of Code › Demonstrative Examples]

### Example 1
[CWE-94: Improper Control of Generation of Code › Demonstrative Examples › Example 1]

This example attempts to write user messages to a message file and allow users to view them.

*Example code (Bad, PHP):*

```php
$MessageFile = "messages.out";
if ($_GET["action"] == "NewMessage") {
    $name = $_GET["name"];
    $message = $_GET["message"];
    $handle = fopen($MessageFile, "a+");
    fwrite($handle, "<b>$name</b> says '$message'<hr>\n");
    fclose($handle);
    echo "Message Saved!<p>\n";
}
else if ($_GET["action"] == "ViewMessages") {
    include($MessageFile);
}
```

While the programmer intends for the MessageFile to only include data, an attacker can provide a message such as:

*Example code (Attack):*

```
name=h4x0r
message=%3C?php%20system(%22/bin/ls%20-l%22);?%3E
```

which will decode to the following:

*Example code (Attack):*

```
<?php system("/bin/ls -l");?>
```

The programmer thought they were just including the contents of a regular data file, but PHP parsed it and executed the code. Now, this code is executed any time people view messages.

[CWE-94: Improper Control of Generation of Code › Demonstrative Examples › Example 1]

Notice that XSS (CWE-79) is also possible in this situation.

### Example 2
[CWE-94: Improper Control of Generation of Code › Demonstrative Examples › Example 2]

edit-config.pl: This CGI script is used to modify settings in a configuration file.

*Example code (Bad, Perl):*

```perl
use CGI qw(:standard);

sub config_file_add_key {
    my ($fname, $key, $arg) = @_;

    # code to add a field/key to a file goes here
}

sub config_file_set_key {
    my ($fname, $key, $arg) = @_;

    # code to set key to a particular file goes here
}

sub config_file_delete_key {
    my ($fname, $key, $arg) = @_;

    # code to delete key from a particular file goes here
}

sub handleConfigAction {
    my ($fname, $action) = @_;
    my $key = param('key');
    my $val = param('val');

    # this is super-efficient code, especially if you have to invoke

    # any one of dozens of different functions!

    my $code = "config_file_$action_key(\$fname, \$key, \$val);";
    eval($code);
}

$configfile = "/home/cwe/config.txt";
print header;
if (defined(param('action'))) {
    handleConfigAction($configfile, param('action'));
}
else {
    print "No action specified!\n";
}
```

[CWE-94: Improper Control of Generation of Code › Demonstrative Examples › Example 2]

The script intends to take the 'action' parameter and invoke one of a variety of functions based on the value of that parameter - config_file_add_key(), config_file_set_key(), or config_file_delete_key(). It could set up a conditional to invoke each function separately, but eval() is a powerful way of doing the same thing in fewer lines of code, especially when a large number of functions or variables are involved. Unfortunately, in this case, the attacker can provide other values in the action parameter, such as:

*Example code (Attack):*

```
add_key(",","); system("/bin/ls");
```

This would produce the following string in handleConfigAction():

*Example code (Result):*

```
config_file_add_key(",","); system("/bin/ls");
```

Any arbitrary Perl code could be added after the attacker has "closed off" the construction of the original function call, in order to prevent parsing errors from causing the malicious eval() to fail before the attacker's payload is activated. This particular manipulation would fail after the system() call, because the "_key(\$fname, \$key, \$val)" portion of the string would cause an error, but this is irrelevant to the attack because the payload has already been activated.

### Example 3
[CWE-94: Improper Control of Generation of Code › Demonstrative Examples › Example 3]

This simple python3 script asks a user to supply a comma-separated list of numbers as input and adds them together.

*Example code (Bad, Python):*

```python
                  def main():
                        sum = 0
    		    try:
                              numbers = eval(input("Enter a comma-separated list of numbers: "))
    		    except SyntaxError:
        		      print("Error: invalid input")
        		      return
                        for num in numbers:
                              sum = sum + num
                        print(f"Sum of {numbers} = {sum}")
                  main()
```

The eval() function can take the user-supplied list and convert it into a Python list object, therefore allowing the programmer to use list comprehension methods to work with the data. However, if code is supplied to the eval() function, it will execute that code. For example, a malicious user could supply the following string:

[CWE-94: Improper Control of Generation of Code › Demonstrative Examples › Example 3]

*Example code (Attack):*

```
__import__('subprocess').getoutput('rm -r *')
```

This would delete all the files in the current directory. For this reason, it is not recommended to use eval() with untrusted input.

A way to accomplish this without the use of eval() is to apply an integer conversion on the input within a try/except block. If the user-supplied input is not numeric, this will raise a ValueError. By avoiding eval(), there is no opportunity for the input string to be executed as code.

*Example code (Good, Python):*

```python
                  def main():
                        sum = 0
                        numbers = input("Enter a comma-separated list of numbers: ").split(",")
                        try:
                              for num in numbers:
                                    sum = sum + int(num)
                              print(f"Sum of {numbers} = {sum}")
                        except ValueError:
                              print("Error: invalid input")
                  main()
```

[CWE-94: Improper Control of Generation of Code › Demonstrative Examples › Example 3]

An alternative, commonly-cited mitigation for this kind of weakness is to use the ast.literal_eval() function, since it is intentionally designed to avoid executing code. However, an adversary could still cause excessive memory or stack consumption via deeply nested structures [REF-1372], so the python documentation discourages use of ast.literal_eval() on untrusted data [REF-1373].

### Example 4
[CWE-94: Improper Control of Generation of Code › Demonstrative Examples › Example 4]

The following code is a workflow job written using YAML. The code attempts to download pull request artifacts, unzip from the artifact called pr.zip and extract the value of the file NR into a variable "pr_number" that will be used later in another job. It attempts to create a github workflow environment variable, writing to $GITHUB_ENV. The environment variable value is retrieved from an external resource.

*Example code (Bad, Other):*

```other
		name: Deploy Preview
		jobs:
    		  deploy:
        		    runs-on: ubuntu-latest
        		    steps:
            		      - name: 'Download artifact'
            		      uses: actions/github-script
            		      with:
                			script: |
                    			  var artifacts = await github.actions.listWorkflowRunArtifacts({
                        			    owner: context.repo.owner,
                        			    repo: context.repo.repo,
                        			    run_id: ${{ github.event.workflow_run.id }},
                    			  });
                    			  var matchPrArtifact = artifacts.data.artifacts.filter((artifact) => {
                        			    return artifact.name == "pr"
                    			  })[0];
                    			  var downloadPr = await github.actions.downloadArtifact({
                        			    owner: context.repo.owner,
                        			    repo: context.repo.repo,
                        			    artifact_id: matchPrArtifact.id,
                        			    archive_format: 'zip',
                    			  });
                    			  var fs = require('fs');
                    			  fs.writeFileSync('${{github.workspace}}/pr.zip', Buffer.from(downloadPr.data));
            		      - run: |
                			unzip pr.zip
                			echo "pr_number=$(cat NR)" >> $GITHUB_ENV
```

[CWE-94: Improper Control of Generation of Code › Demonstrative Examples › Example 4]

The code does not neutralize the value of the file NR, e.g. by validating that NR only contains a number (CWE-1284). The NR file is attacker controlled because it originates from a pull request that produced pr.zip.

The attacker could escape the existing pr_number and create a new variable using a "\n" (CWE-93) followed by any environment variable to be added such as:

*Example code (Attack):*

```
		\nNODE_OPTIONS="--experimental-modules --experiments-loader=data:text/javascript,console.log('injected code');//"
```

This would result in injecting and running javascript code (CWE-94) on the workflow runner with elevated privileges.

*Example code (Good, Other):*

```other
		The code could be modified to validate that the NRfile only contains a numeric value, or the code couldretrieve the PR number from a more trusted source.
```

## Related Weaknesses
[CWE-94: Improper Control of Generation of Code › Related Weaknesses]

- ChildOf CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component
- ChildOf CWE-913: Improper Control of Dynamically-Managed Code Resources

Related OWASP Cheat Sheets: Injection Prevention Cheat Sheet
