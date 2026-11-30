# CWE-611: Improper Restriction of XML External Entity Reference
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/611.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base
Also known as: XXE

## Description
[CWE-611: Improper Restriction of XML External Entity Reference › Description]

The product processes an XML document that can contain XML entities with URIs that resolve to documents outside of the intended sphere of control, causing the product to embed incorrect documents into its output.

## Vulnerable Code Patterns
[CWE-611: Improper Restriction of XML External Entity Reference › Vulnerable Code Patterns]

Typical vulnerable code for CWE-611 (XML External Entity (XXE)), curated by this project (not MITRE text):
- Java: DocumentBuilderFactory.newInstance()  default DocumentBuilderFactory  parse(request.getInputStream())  no disallow-doctype-decl
- Java: SAXParserFactory  XMLInputFactory  TransformerFactory  SAXReader  SAXBuilder  with default settings
- Python: lxml.etree.fromstring(data, etree.XMLParser(resolve_entities=True))  xml.sax  xml.dom.minidom  use defusedxml
- PHP: libxml_disable_entity_loader(false)  simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT)  LIBXML_NOENT  DOMDocument::loadXML
- C#/.NET: XmlDocument with XmlResolver set  XmlReaderSettings DtdProcessing = DtdProcessing.Parse
- Node.js: libxmljs.parseXml(xml, { noent: true })  SVG/DOCX uploads parsed as XML

Fix for CWE-611: Disable DTDs (doctype declarations) and external entity resolution in every XML parser, e.g. setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) in Java or defusedxml in Python.
See: XML External Entity Prevention Cheat Sheet.

## Common Consequences
[CWE-611: Improper Restriction of XML External Entity Reference › Common Consequences]

- Scope: Confidentiality; Impact: Read Application Data, Read Files or Directories. If the attacker is able to include a crafted DTD and a default entity resolver is enabled, the attacker may be able to access arbitrary files on the system. By submitting an XML file that defines an external entity with a file:// URI, an attacker can cause the processing application to read the contents of a local file. For example, a URI such as "file:///c:/winnt/win.ini" designates (in Windows) the file C:\Winnt\win.ini, or file:///etc/passwd designates the password file in Unix-based systems. Once the content of the URI is read, it is fed back into the application that is processing the XML. This application may echo back the data (e.g., in an error message), thereby exposing the file contents.
- Scope: Integrity; Impact: Bypass Protection Mechanism. An attacker may supply a crafted DTD using URIs with schemes such as http://, forcing the application to make outgoing HTTP requests to servers that the attacker cannot reach directly, which can be used to bypass firewall restrictions; hide the source of attacks such as port scanning; or otherwise leverage the server's trust relationship with other entities.
- Scope: Availability; Impact: DoS: Resource Consumption (CPU), DoS: Resource Consumption (Memory). The product could consume excessive CPU cycles or memory using a URI that points to a large file, or a device that always returns data such as /dev/random. Alternately, the URI could reference a file that contains many nested or recursive entity references to further slow down parsing.

## Potential Mitigations
[CWE-611: Improper Restriction of XML External Entity Reference › Potential Mitigations]

**Phase: Implementation, System Configuration**

Many XML parsers and validators can be configured to disable external entity expansion.

## Related Weaknesses
[CWE-611: Improper Restriction of XML External Entity Reference › Related Weaknesses]

- ChildOf CWE-610: Externally Controlled Reference to a Resource in Another Sphere
- PeerOf CWE-441: Unintended Proxy or Intermediary

Related OWASP Cheat Sheets: XML External Entity Prevention Cheat Sheet
