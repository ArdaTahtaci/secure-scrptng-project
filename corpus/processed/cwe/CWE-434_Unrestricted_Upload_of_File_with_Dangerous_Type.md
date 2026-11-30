# CWE-434: Unrestricted Upload of File with Dangerous Type
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/434.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base
Also known as: Unrestricted File Upload

## Description
[CWE-434: Unrestricted Upload of File with Dangerous Type › Description]

The product allows the upload or transfer of dangerous file types that are automatically processed within its environment.

## Vulnerable Code Patterns
[CWE-434: Unrestricted Upload of File with Dangerous Type › Vulnerable Code Patterns]

Typical vulnerable code for CWE-434 (Unrestricted Upload of File with Dangerous Type), curated by this project (not MITRE text):
- Flask: f = request.files['file']; f.save(os.path.join(UPLOAD_DIR, f.filename))  f.save  file.filename  no extension check
- Express multer: multer({ dest: 'public/uploads' })  storage keeps originalname  file.originalname  no fileFilter
- PHP: move_uploaded_file($_FILES['f']['tmp_name'], "uploads/" . $_FILES['f']['name'])  move_uploaded_file  trusting $_FILES type
- Java: part.write(uploadPath + part.getSubmittedFileName())  MultipartFile.transferTo(new File(dir, file.getOriginalFilename()))
- Checks only Content-Type header or mimetype  denylist .php only  saved in web root
- C#: file.SaveAs(Server.MapPath("~/uploads/" + file.FileName))  IFormFile.FileName

Fix for CWE-434: Allowlist extensions and validate file content/type, generate a new random filename, enforce size limits, and store uploads outside the web root (or on a separate domain) without execute permissions.
See: File Upload Cheat Sheet, Input Validation Cheat Sheet.

## Common Consequences
[CWE-434: Unrestricted Upload of File with Dangerous Type › Common Consequences]

- Scope: Integrity, Confidentiality, Availability; Impact: Execute Unauthorized Code or Commands. Arbitrary code execution is possible if an uploaded file is interpreted and executed as code by the recipient. This is especially true for web-server extensions such as .asp and .php because these file types are often treated as automatically executable, even when file system permissions do not specify execution. For example, in Unix environments, programs typically cannot run unless the execute bit is set, but PHP programs may be executed by the web server without directly invoking them on the operating system.

## Potential Mitigations
[CWE-434: Unrestricted Upload of File with Dangerous Type › Potential Mitigations]

**Phase: Architecture and Design**

Generate a new, unique filename for an uploaded file instead of using the user-supplied filename, so that no external input is used at all.[REF-422] [REF-423]

**Phase: Architecture and Design** (Strategy: Enforcement by Conversion)

When the set of acceptable objects, such as filenames or URLs, is limited or known, create a mapping from a set of fixed input values (such as numeric IDs) to the actual filenames or URLs, and reject all other inputs.

**Phase: Architecture and Design**

Consider storing the uploaded files outside of the web document root entirely. Then, use other mechanisms to deliver the files dynamically. [REF-423]

**Phase: Implementation** (Strategy: Input Validation)

Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does.

[CWE-434: Unrestricted Upload of File with Dangerous Type › Potential Mitigations]

When performing input validation, consider all potentially relevant properties, including length, type of input, the full range of acceptable values, missing or extra inputs, syntax, consistency across related fields, and conformance to business rules. As an example of business rule logic, "boat" may be syntactically valid because it only contains alphanumeric characters, but it is not valid if the input is only expected to contain colors such as "red" or "blue."

Do not rely exclusively on looking for malicious or malformed inputs. This is likely to miss at least one undesirable input, especially if the code's environment changes. This can give attackers enough room to bypass the intended validation. However, denylists can be useful for detecting potential attacks or determining which inputs are so malformed that they should be rejected outright.

For example, limiting filenames to alphanumeric characters can help to restrict the introduction of unintended file extensions.

[CWE-434: Unrestricted Upload of File with Dangerous Type › Potential Mitigations]

**Phase: Architecture and Design**

Define a very limited set of allowable extensions and only generate filenames that end in these extensions. Consider the possibility of XSS (CWE-79) before allowing .html or .htm file types.

**Phase: Implementation** (Strategy: Input Validation)

Ensure that only one extension is used in the filename. Some web servers, including some versions of Apache, may process files based on inner extensions so that "filename.php.gif" is fed to the PHP interpreter.[REF-422] [REF-423]

**Phase: Implementation**

When running on a web server that supports case-insensitive filenames, perform case-insensitive evaluations of the extensions that are provided.

**Phase: Architecture and Design**

For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values would be submitted to the server.

[CWE-434: Unrestricted Upload of File with Dangerous Type › Potential Mitigations]

**Phase: Implementation**

Do not rely exclusively on sanity checks of file contents to ensure that the file is of the expected type and size. It may be possible for an attacker to hide code in some file segments that will still be executed by the server. For example, GIF images may contain a free-form comments field.

**Phase: Implementation**

Do not rely exclusively on the MIME content type or filename attribute when determining how to render a file. Validating the MIME content type and ensuring that it matches the extension is only a partial solution.

**Phase: Architecture and Design, Operation** (Strategy: Environment Hardening)

Run your code using the lowest privileges that are required to accomplish the necessary tasks [REF-76]. If possible, create isolated accounts with limited privileges that are only used for a single task. That way, a successful attack will not immediately give the attacker access to the rest of the software or its environment. For example, database applications rarely need to run as the database administrator, especially in day-to-day operations.

[CWE-434: Unrestricted Upload of File with Dangerous Type › Potential Mitigations]

**Phase: Architecture and Design, Operation** (Strategy: Sandbox or Jail)

Run the code in a "jail" or similar sandbox environment that enforces strict boundaries between the process and the operating system. This may effectively restrict which files can be accessed in a particular directory or which commands can be executed by the software.

OS-level examples include the Unix chroot jail, AppArmor, and SELinux. In general, managed code may provide some protection. For example, java.io.FilePermission in the Java SecurityManager allows the software to specify restrictions on file operations.

This may not be a feasible solution, and it only limits the impact to the operating system; the rest of the application may still be subject to compromise.

Be careful to avoid CWE-243 and other weaknesses related to jails.

Effectiveness: Limited

## Demonstrative Examples
[CWE-434: Unrestricted Upload of File with Dangerous Type › Demonstrative Examples]

### Example 1
[CWE-434: Unrestricted Upload of File with Dangerous Type › Demonstrative Examples › Example 1]

The following code intends to allow a user to upload a picture to the web server. The HTML code that drives the form on the user end has an input field of type "file".

*Example code (Good, HTML):*

```html
<form action="upload_picture.php" method="post" enctype="multipart/form-data">

Choose a file to upload:
<input type="file" name="filename"/>
<br/>
<input type="submit" name="submit" value="Submit"/>

</form>
```

Once submitted, the form above sends the file to upload_picture.php on the web server. PHP stores the file in a temporary location until it is retrieved (or discarded) by the server side code. In this example, the file is moved to a more permanent pictures/ directory.

*Example code (Bad, PHP):*

```php
// Define the target location where the picture being

// uploaded is going to be saved.
$target = "pictures/" . basename($_FILES['uploadedfile']['name']);

// Move the uploaded file to the new location.
if(move_uploaded_file($_FILES['uploadedfile']['tmp_name'], $target))
{
    echo "The picture has been successfully uploaded.";
}
else
{
    echo "There was an error uploading the picture, please try again.";
}
```

[CWE-434: Unrestricted Upload of File with Dangerous Type › Demonstrative Examples › Example 1]

The problem with the above code is that there is no check regarding type of file being uploaded. Assuming that pictures/ is available in the web document root, an attacker could upload a file with the name:

*Example code (Attack):*

```
malicious.php
```

Since this filename ends in ".php" it can be executed by the web server. In the contents of this uploaded file, the attacker could use:

*Example code (Attack, PHP):*

```php
<?php
    system($_GET['cmd']);

?>
```

Once this file has been installed, the attacker can enter arbitrary commands to execute using a URL such as:

*Example code (Attack):*

```
http://server.example.com/upload_dir/malicious.php?cmd=ls%20-l
```

which runs the "ls -l" command - or any other type of command that the attacker wants to specify.

### Example 2
[CWE-434: Unrestricted Upload of File with Dangerous Type › Demonstrative Examples › Example 2]

The following code demonstrates the unrestricted upload of a file with a Java servlet and a path traversal vulnerability. The action attribute of an HTML form is sending the upload file request to the Java servlet.

*Example code (Good, HTML):*

```html
<form action="FileUploadServlet" method="post" enctype="multipart/form-data">

Choose a file to upload:
<input type="file" name="filename"/>
<br/>
<input type="submit" name="submit" value="Submit"/>

</form>
```

When submitted the Java servlet's doPost method will receive the request, extract the name of the file from the Http request header, read the file contents from the request and output the file to the local upload directory.

*Example code (Bad, Java):*

```java
public class FileUploadServlet extends HttpServlet {
    ...

    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        response.setContentType("text/html");
        PrintWriter out = response.getWriter();
        String contentType = request.getContentType();

        // the starting position of the boundary header
        int ind = contentType.indexOf("boundary=");
        String boundary = contentType.substring(ind+9);

        String pLine = new String();
        String uploadLocation = new String(UPLOAD_DIRECTORY_STRING); //Constant value

        // verify that content type is multipart form data
        if (contentType != null && contentType.indexOf("multipart/form-data") != -1) {
            // extract the filename from the Http header
            BufferedReader br = new BufferedReader(new InputStreamReader(request.getInputStream()));
            ...
            pLine = br.readLine();
            String filename = pLine.substring(pLine.lastIndexOf("\\"), pLine.lastIndexOf("\""));
            ...

            // output the file to the local upload directory
            try {
                BufferedWriter bw = new BufferedWriter(new FileWriter(uploadLocation+filename, true));
                for (String line; (line=br.readLine())!=null; ) {
                    if (line.indexOf(boundary) == -1) {
                        bw.write(line);
                        bw.newLine();
                        bw.flush();
                    }
                } //end of for loop
                bw.close();

            } catch (IOException ex) {...}
            // output successful upload response HTML page
        }
        // output unsuccessful upload response HTML page
        else
        {...}
    }
        ...
}
```

[CWE-434: Unrestricted Upload of File with Dangerous Type › Demonstrative Examples › Example 2]

This code does not perform a check on the type of the file being uploaded (CWE-434). This could allow an attacker to upload any executable file or other file with malicious code.

Additionally, the creation of the BufferedWriter object is subject to relative path traversal (CWE-23). Since the code does not check the filename that is provided in the header, an attacker can use "../" sequences to write to files outside of the intended directory. Depending on the executing environment, the attacker may be able to specify arbitrary files to write to, leading to a wide variety of consequences, from code execution, XSS (CWE-79), or system crash.

## Related Weaknesses
[CWE-434: Unrestricted Upload of File with Dangerous Type › Related Weaknesses]

- ChildOf CWE-669: Incorrect Resource Transfer Between Spheres
- PeerOf CWE-351: Insufficient Type Distinction
- PeerOf CWE-436: Interpretation Conflict
- PeerOf CWE-430: Deployment of Wrong Handler

Related OWASP Cheat Sheets: File Upload Cheat Sheet
