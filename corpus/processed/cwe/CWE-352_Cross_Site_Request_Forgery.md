# CWE-352: Cross-Site Request Forgery
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/352.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Compound
Also known as: Session Riding, Cross Site Reference Forgery, XSRF, CSRF

## Description
[CWE-352: Cross-Site Request Forgery › Description]

The web application does not, or cannot, sufficiently verify whether a request was intentionally provided by the user who sent the request, which could have originated from an unauthorized actor.

## Vulnerable Code Patterns
[CWE-352: Cross-Site Request Forgery › Vulnerable Code Patterns]

Typical vulnerable code for CWE-352 (Cross-Site Request Forgery (CSRF)), curated by this project (not MITRE text):
- Flask: @app.route('/transfer', methods=['POST']) without Flask-WTF CSRFProtect  WTF_CSRF_ENABLED = False
- Django: @csrf_exempt on state-changing view  csrf_exempt  CsrfViewMiddleware removed
- Express: cookie session + app.post('/change-email') with no CSRF token  csurf / csrf-csrf not used
- Spring: http.csrf().disable()  csrf().disable  Rails: skip_before_action :verify_authenticity_token
- State change via GET: app.get('/delete?id=')  <img src> triggers action
- Cookies: SameSite=None  no SameSite attribute  PHP form without token check

Fix for CWE-352: Use the framework's built-in CSRF protection (synchronizer token or signed double-submit cookie) for all state-changing requests, never change state with GET, and set SameSite on session cookies as defense in depth.
See: Cross-Site Request Forgery Prevention Cheat Sheet, Session Management Cheat Sheet.

## Common Consequences
[CWE-352: Cross-Site Request Forgery › Common Consequences]

- Scope: Confidentiality, Integrity, Availability, Non-Repudiation, Access Control; Impact: Gain Privileges or Assume Identity, Bypass Protection Mechanism, Read Application Data, Modify Application Data, DoS: Crash, Exit, or Restart. The consequences will vary depending on the nature of the functionality that is vulnerable to CSRF. An attacker could trick a client into making an unintentional request to the web server via a URL, image load, XmlHttpRequest, etc., which would then be treated as an authentic request from the client - effectively performing any operations as the victim, leading to an exposure of data, unintended code execution, etc. If the victim is an administrator or privileged user, the consequences may include obtaining complete control over the web application - deleting or stealing data, uninstalling the product, or using it to launch other attacks against all of the product's users. Because the attacker has the identity of the victim, the scope of CSRF is limited only by the victim's privileges.

## Potential Mitigations
[CWE-352: Cross-Site Request Forgery › Potential Mitigations]

**Phase: Architecture and Design** (Strategy: Libraries or Frameworks)

Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid [REF-1482].

For example, use anti-CSRF packages such as the OWASP CSRFGuard. [REF-330]

Another example is the ESAPI Session Management control, which includes a component for CSRF. [REF-45]

**Phase: Implementation**

Ensure that the application is free of cross-site scripting issues (CWE-79), because most CSRF defenses can be bypassed using attacker-controlled script.

**Phase: Architecture and Design**

Generate a unique nonce for each form, place the nonce into the form, and verify the nonce upon receipt of the form. Be sure that the nonce is not predictable (CWE-330). [REF-332]

**Phase: Architecture and Design**

[CWE-352: Cross-Site Request Forgery › Potential Mitigations]

Identify especially dangerous operations. When the user performs a dangerous operation, send a separate confirmation request to ensure that the user intended to perform that operation.

**Phase: Architecture and Design**

Use the "double-submitted cookie" method as described by Felten and Zeller:

When a user visits a site, the site should generate a pseudorandom value and set it as a cookie on the user's machine. The site should require every form submission to include this value as a form value and also as a cookie value. When a POST request is sent to the site, the request should only be considered valid if the form value and the cookie value are the same.

Because of the same-origin policy, an attacker cannot read or modify the value stored in the cookie. To successfully submit a form on behalf of the user, the attacker would have to correctly guess the pseudorandom value. If the pseudorandom value is cryptographically strong, this will be prohibitively difficult.

[CWE-352: Cross-Site Request Forgery › Potential Mitigations]

This technique requires Javascript, so it may not work for browsers that have Javascript disabled. [REF-331]

**Phase: Architecture and Design**

Do not use the GET method for any request that triggers a state change.

**Phase: Implementation**

Check the HTTP Referer header to see if the request originated from an expected page. This could break legitimate functionality, because users or proxies may have disabled sending the Referer for privacy reasons.

## Demonstrative Examples
[CWE-352: Cross-Site Request Forgery › Demonstrative Examples]

### Example 1
[CWE-352: Cross-Site Request Forgery › Demonstrative Examples › Example 1]

This example PHP code attempts to secure the form submission process by validating that the user submitting the form has a valid session. A CSRF attack would not be prevented by this countermeasure because the attacker forges a request through the user's web browser in which a valid session already exists.

The following HTML is intended to allow a user to update a profile.

*Example code (Bad, HTML):*

```html
<form action="/url/profile.php" method="post">
<input type="text" name="firstname"/>
<input type="text" name="lastname"/>
<br/>
<input type="text" name="email"/>
<input type="submit" name="submit" value="Update"/>
</form>
```

profile.php contains the following code.

*Example code (Bad, PHP):*

```php
// initiate the session in order to validate sessions

session_start();

//if the session is registered to a valid user then allow update

if (! session_is_registered("username")) {

    echo "invalid session detected!";

    // Redirect user to login page
    [...]

    exit;
}

// The user session is valid, so process the request

// and update the information

update_profile();

function update_profile {

    // read in the data from $POST and send an update

    // to the database
    SendUpdateToDatabase($_SESSION['username'], $_POST['email']);
    [...]
    echo "Your profile has been successfully updated.";
}
```

[CWE-352: Cross-Site Request Forgery › Demonstrative Examples › Example 1]

This code may look protected since it checks for a valid session. However, CSRF attacks can be staged from virtually any tag or HTML construct, including image tags, links, embed or object tags, or other attributes that load background images.

The attacker can then host code that will silently change the username and email address of any user that visits the page while remaining logged in to the target web application. The code might be an innocent-looking web page such as:

*Example code (Attack, HTML):*

```html
<SCRIPT>
function SendAttack () {
    form.email = "attacker@example.com";
    // send to profile.php
    form.submit();
}
</SCRIPT>

<BODY onload="javascript:SendAttack();">

<form action="http://victim.example.com/profile.php" id="form" method="post">
<input type="hidden" name="firstname" value="Funny">
<input type="hidden" name="lastname" value="Joke">
<br/>
<input type="hidden" name="email">
</form>
```

[CWE-352: Cross-Site Request Forgery › Demonstrative Examples › Example 1]

Notice how the form contains hidden fields, so when it is loaded into the browser, the user will not notice it. Because SendAttack() is defined in the body's onload attribute, it will be automatically called when the victim loads the web page.

Assuming that the user is already logged in to victim.example.com, profile.php will see that a valid user session has been established, then update the email address to the attacker's own address. At this stage, the user's identity has been compromised, and messages sent through this profile could be sent to the attacker's address.

## Related Weaknesses
[CWE-352: Cross-Site Request Forgery › Related Weaknesses]

- ChildOf CWE-345: Insufficient Verification of Data Authenticity
- Requires CWE-346: Origin Validation Error
- Requires CWE-441: Unintended Proxy or Intermediary
- Requires CWE-642: External Control of Critical State Data
- Requires CWE-613: DEPRECATED: Insufficient Session Expiration

Related OWASP Cheat Sheets: Cross-Site Request Forgery Prevention Cheat Sheet
