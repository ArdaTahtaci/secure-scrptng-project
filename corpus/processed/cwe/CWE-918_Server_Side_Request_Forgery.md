# CWE-918: Server-Side Request Forgery
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/918.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base
Also known as: XSPA, SSRF

## Description
[CWE-918: Server-Side Request Forgery › Description]

The web server receives a URL or similar request from an upstream component and retrieves the contents of this URL, but it does not sufficiently ensure that the request is being sent to the expected destination.

## Vulnerable Code Patterns
[CWE-918: Server-Side Request Forgery › Vulnerable Code Patterns]

Typical vulnerable code for CWE-918 (Server-Side Request Forgery (SSRF)), curated by this project (not MITRE text):
- Python: requests.get(request.args['url'])  requests.get(user_url)  urllib.request.urlopen(url)  httpx.get
- Node.js: axios.get(req.query.url)  fetch(req.body.webhook)  http.get(url)  got(url)
- Java: new URL(request.getParameter("url")).openConnection()  URL.openStream  RestTemplate.getForObject(url)  HttpClient
- PHP: file_get_contents($_GET['url'])  curl_setopt($ch, CURLOPT_URL, $_GET['url'])  curl_exec
- Go: http.Get(r.URL.Query().Get("url"))  C#: HttpClient.GetAsync(userUrl)  WebClient.DownloadString
- Features: image fetch by URL, webhooks, PDF renderers, URL preview  reaching 169.254.169.254 or localhost

Fix for CWE-918: Allowlist permitted destinations (scheme, host, port) instead of accepting arbitrary URLs; resolve and block private, loopback and link-local IPs, disable redirects, and restrict outbound traffic at the network layer.
See: Server Side Request Forgery Prevention Cheat Sheet.

## Common Consequences
[CWE-918: Server-Side Request Forgery › Common Consequences]

- Scope: Confidentiality; Impact: Read Application Data
- Scope: Integrity; Impact: Execute Unauthorized Code or Commands
- Scope: Access Control; Impact: Bypass Protection Mechanism. By providing URLs to unexpected hosts or ports, attackers can make it appear that the server is sending the request, possibly bypassing access controls such as firewalls that prevent the attackers from accessing the URLs directly. The server can be used as a proxy to conduct port scanning of hosts in internal networks, use other URLs such as that can access documents on the system (using file://), or use other protocols such as gopher:// or tftp://, which may provide greater control over the contents of requests.

## Potential Mitigations
[CWE-918: Server-Side Request Forgery › Potential Mitigations]

**Phase: Implementation, Operation**

If there is a known list of applications, IP, hostname, and/or domains to which the product is allowed to communicate, then use allowlists to ensure that outgoing requests are restricted to these known entities. The allowlists could be in the application code or possibly enforced by firewalls or network segmentation [REF-1511].

**Phase: Implementation, Operation**

If the product is expected to be able to connect to arbitrary IP addresses or domains, consider using a denylist that includes private network addresses, internal domain names, etc. The denylist could be in the application code or possibly enforced by firewalls or network segmentation [REF-1511].

Effectiveness: Moderate

**Phase: Implementation** (Strategy: Input Validation)

Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does.

[CWE-918: Server-Side Request Forgery › Potential Mitigations]

When performing input validation, consider all potentially relevant properties, including length, type of input, the full range of acceptable values, missing or extra inputs, syntax, consistency across related fields, and conformance to business rules. As an example of business rule logic, "boat" may be syntactically valid because it only contains alphanumeric characters, but it is not valid if the input is only expected to contain colors such as "red" or "blue."

Do not rely exclusively on looking for malicious or malformed inputs. This is likely to miss at least one undesirable input, especially if the code's environment changes. This can give attackers enough room to bypass the intended validation. However, denylists can be useful for detecting potential attacks or determining which inputs are so malformed that they should be rejected outright.

When constructing outgoing requests from input strings, use stringent allowlists that limit the character set based on the expected value of the parameter in the request. This will indirectly limit the scope of an attack, but this technique is less important than proper output encoding and escaping.

## Demonstrative Examples
[CWE-918: Server-Side Request Forgery › Demonstrative Examples]

### Example 1
[CWE-918: Server-Side Request Forgery › Demonstrative Examples › Example 1]

This code intends to receive a URL from a user, access the URL, and return the results to the user.

*Example code (Bad, PHP):*

```php
$url = $_GET['url'];# User-controlled input

# Fetch the content of the provided URL
$response = file_get_contents($url);

echo $response;
```

The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly accepts a user-supplied URL from the $_GET['url'] parameter and fetches its content using file_get_contents(), without any validation or restrictions. This allows an attacker to request internal or restricted resources within the server's network, such as internal admin panels, cloud metadata endpoints, or local services running on localhost.

*Example code (Good, PHP):*

```php
# Define allowed URLs (or domains)
$allowed_urls = [
    'https://example.com/data.json',
    'https://api.example.com/info',
];

# Get the user-provided URL
$url = $_GET['url'] ?? '';
# Validate against allowed URLs
if (!in_array($url, $allowed_urls)) {
    http_response_code(400);
    echo "Invalid or unauthorized URL.";
    exit;
}

# Fetch content safely
$response = @file_get_contents($url);
if ($response === false) {
    http_response_code(500);
    echo "Failed to fetch content.";
    exit;
}

echo htmlspecialchars($response);# Escape output for safety
```

## Related Weaknesses
[CWE-918: Server-Side Request Forgery › Related Weaknesses]

- ChildOf CWE-441: Unintended Proxy or Intermediary
- ChildOf CWE-610: Externally Controlled Reference to a Resource in Another Sphere

Related OWASP Cheat Sheets: Server Side Request Forgery Prevention Cheat Sheet
