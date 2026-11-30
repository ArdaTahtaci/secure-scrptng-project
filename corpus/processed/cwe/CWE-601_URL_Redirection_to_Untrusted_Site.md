# CWE-601: URL Redirection to Untrusted Site
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/601.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base
Also known as: Open Redirect, Cross-site Redirect, Cross-domain Redirect, Unvalidated Redirect, Drive-by download

## Description
[CWE-601: URL Redirection to Untrusted Site › Description]

The web application accepts a user-controlled input that specifies a link to an external site, and uses that link in a redirect.

## Vulnerable Code Patterns
[CWE-601: URL Redirection to Untrusted Site › Vulnerable Code Patterns]

Typical vulnerable code for CWE-601 (Open Redirect), curated by this project (not MITRE text):
- Express: res.redirect(req.query.next)  res.redirect(req.query.returnUrl)  res.redirect  location header from input
- Flask: return redirect(request.args.get('next'))  redirect(request.args['url'])  Django: HttpResponseRedirect(request.GET['next'])
- Java: response.sendRedirect(request.getParameter("url"))  sendRedirect  Spring "redirect:" + url
- PHP: header("Location: " . $_GET['url'])  header Location
- C#: return Redirect(returnUrl)  Response.Redirect(Request.QueryString["url"])  Go: http.Redirect(w, r, r.FormValue("next"), 302)
- JS: window.location = params.get('redirect')  location.href  weak check url.startsWith('/') allows //evil

Fix for CWE-601: Avoid redirect targets from user input; otherwise map to an allowlist of destinations or accept only validated relative paths (e.g. Django url_has_allowed_host_and_scheme, ASP.NET Url.IsLocalUrl).
See: Input Validation Cheat Sheet.

## Common Consequences
[CWE-601: URL Redirection to Untrusted Site › Common Consequences]

- Scope: Access Control; Impact: Bypass Protection Mechanism, Gain Privileges or Assume Identity. The user may be redirected to an untrusted page that contains malware which may then compromise the user's system. In some cases, an open redirect can also enable the immediate download of a file without the user's permission, because the redirection to an external site may lead to endpoints on those sites that automatically trigger a download action ("drive-by download" [REF-1478]). This will expose the user to extensive risk. The user's interaction with the web server may also be compromised if the malware conducts keylogging or other attacks that steal credentials, personally identifiable information (PII), or other important data.
- Scope: Access Control, Confidentiality, Other; Impact: Bypass Protection Mechanism, Gain Privileges or Assume Identity, Other. By modifying the URL value to a malicious site, an attacker may successfully launch a phishing scam. The user may be subjected to phishing attacks by being redirected to an untrusted page. The phishing attack may point to an attacker controlled web page that appears to be a trusted web site. The phishers may then steal the user's credentials and then use these credentials to access the legitimate web site. Because the server name in the modified link is identical to the original site, phishing attempts can appear more trustworthy.

## Potential Mitigations
[CWE-601: URL Redirection to Untrusted Site › Potential Mitigations]

**Phase: Implementation** (Strategy: Input Validation)

Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does.

When performing input validation, consider all potentially relevant properties, including length, type of input, the full range of acceptable values, missing or extra inputs, syntax, consistency across related fields, and conformance to business rules. As an example of business rule logic, "boat" may be syntactically valid because it only contains alphanumeric characters, but it is not valid if the input is only expected to contain colors such as "red" or "blue."

Do not rely exclusively on looking for malicious or malformed inputs. This is likely to miss at least one undesirable input, especially if the code's environment changes. This can give attackers enough room to bypass the intended validation. However, denylists can be useful for detecting potential attacks or determining which inputs are so malformed that they should be rejected outright.

[CWE-601: URL Redirection to Untrusted Site › Potential Mitigations]

Use a list of approved URLs or domains to be used for redirection.

**Phase: Architecture and Design**

Use an intermediate disclaimer page that provides the user with a clear warning that they are leaving the current site. Implement a long timeout before the redirect occurs, or force the user to click on the link. Be careful to avoid XSS problems (CWE-79) when generating the disclaimer page.

**Phase: Architecture and Design** (Strategy: Enforcement by Conversion)

When the set of acceptable objects, such as filenames or URLs, is limited or known, create a mapping from a set of fixed input values (such as numeric IDs) to the actual filenames or URLs, and reject all other inputs.

For example, ID 1 could map to "/login.asp" and ID 2 could map to "http://www.example.com/". Features such as the ESAPI AccessReferenceMap [REF-45] provide this capability.

**Phase: Architecture and Design**

[CWE-601: URL Redirection to Untrusted Site › Potential Mitigations]

Ensure that no externally-supplied requests are honored by requiring that all redirect requests include a unique nonce generated by the application [REF-483]. Be sure that the nonce is not predictable (CWE-330).

**Phase: Architecture and Design, Implementation** (Strategy: Attack Surface Reduction)

Understand all the potential areas where untrusted inputs can enter your software: parameters or arguments, cookies, anything read from the network, environment variables, reverse DNS lookups, query results, request headers, URL components, e-mail, files, filenames, databases, and any external systems that provide data to the application. Remember that such inputs may be obtained indirectly through API calls.

Many open redirect problems occur because the programmer assumed that certain inputs could not be modified, such as cookies and hidden form fields.

**Phase: Operation** (Strategy: Firewall)

[CWE-601: URL Redirection to Untrusted Site › Potential Mitigations]

Use an application firewall that can detect attacks against this weakness. It can be beneficial in cases in which the code cannot be fixed (because it is controlled by a third party), as an emergency prevention measure while more comprehensive software assurance measures are applied, or to provide defense in depth [REF-1481].

Effectiveness: Moderate

## Demonstrative Examples
[CWE-601: URL Redirection to Untrusted Site › Demonstrative Examples]

### Example 1
[CWE-601: URL Redirection to Untrusted Site › Demonstrative Examples › Example 1]

The following code obtains a URL from the query string and then redirects the user to that URL.

*Example code (Bad, PHP):*

```php
$redirect_url = $_GET['url'];
header("Location: " . $redirect_url);
```

The problem with the above code is that an attacker could use this page as part of a phishing scam by redirecting users to a malicious site. For example, assume the above code is in the file example.php. An attacker could supply a user with the following link:

*Example code (Attack):*

```
http://example.com/example.php?url=http://malicious.example.com
```

The user sees the link pointing to the original trusted site (example.com) and does not realize the redirection that could take place.

### Example 2
[CWE-601: URL Redirection to Untrusted Site › Demonstrative Examples › Example 2]

The following code is a Java servlet that will receive a GET request with a url parameter in the request to redirect the browser to the address specified in the url parameter. The servlet will retrieve the url parameter value from the request and send a response to redirect the browser to the url address.

*Example code (Bad, Java):*

```java
public class RedirectServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        String query = request.getQueryString();
        if (query.contains("url")) {
            String url = request.getParameter("url");
            response.sendRedirect(url);
        }
    }
}
```

The problem with this Java servlet code is that an attacker could use the RedirectServlet as part of an e-mail phishing scam to redirect users to a malicious site. An attacker could send an HTML formatted e-mail directing the user to log into their account by including in the e-mail the following link:

[CWE-601: URL Redirection to Untrusted Site › Demonstrative Examples › Example 2]

*Example code (Attack, HTML):*

```html
<a href="http://bank.example.com/redirect?url=http://attacker.example.net">Click here to log in</a>
```

The user may assume that the link is safe since the URL starts with their trusted bank, bank.example.com. However, the user will then be redirected to the attacker's web site (attacker.example.net) which the attacker may have made to appear very similar to bank.example.com. The user may then unwittingly enter credentials into the attacker's web page and compromise their bank account. A Java servlet should never redirect a user to a URL without verifying that the redirect address is a trusted site.

## Related Weaknesses
[CWE-601: URL Redirection to Untrusted Site › Related Weaknesses]

- ChildOf CWE-610: Externally Controlled Reference to a Resource in Another Sphere
