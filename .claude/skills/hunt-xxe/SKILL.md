---
name: hunt-xxe
description: "Trigger: XML external entity review (XXE, CWE-611). Review parser settings and use authorized, minimal synthetic tests."
---

## Activation Contract

Use this skill to review authorized XML-processing paths and perform minimal synthetic tests within the engagement's scope. Produce an evidence-backed finding or record what remains unknown. Do not read files, retrieve data, send callbacks, or pivot to other hosts.

## Hard Rules

- Review only artifacts and techniques covered by the engagement or program. Stop if scope, authorization, or artifact provenance is unclear.
- Do not extract data, exfiltrate, initiate callbacks, or resolve file or network resources through a parser.
- Do not collect or replay credentials beyond the operator's own test accounts. Use synthetic markers and sanitized evidence.
- Do not create accounts, upload or plant files, change target state, or stress parser limits.
- Keep only the minimum evidence. Stop if unexpected data, an unexplained state change, or an operator stop instruction appears.
- Do not install tools, contact third-party services, enumerate unrelated targets, or pivot to other hosts.

## Locate XML Processing in Existing Artifacts

| Surface | Clues in captures, source or configuration | Confirm in local source |
|---|---|---|
| XML APIs and imports | `/api/v*/xml`, `/parse`, `/import`; `application/xml` or `text/xml` | Route, media-type dispatch, parser factory, parsed field |
| SOAP, XML-RPC, WebDAV | `/soap/*`, `/wsdl`, `.asmx`, `/xmlrpc`, `/webdav`; `application/soap+xml` or `text/xml` | SOAP envelope handler and any downstream parser |
| SAML/SSO | Assertion Consumer Service routes such as `/saml/acs` | Decoder and parser configuration; never use stored assertions as fixtures |
| Feed and document processing | `/rss`, `/feed`, `/sitemap`, `/upload`, `/convert`; SVG, DOCX, XLSX, PPTX | Actual import, thumbnail or converter worker; archive member and parser options, not just the uploader |
| Secondary input paths | Alternative configured media types; multipart imports; documented JSON-to-XML conversion | Handler selection and the location of any second parse |

`Accept: application/xml` can describe response negotiation only. An XML response, absent `X-Content-Type-Options`, server banner, or client-side `DOMParser`/`XMLSerializer` reference does not prove server-side XML parsing or unsafe configuration. Use these signals to find the corresponding handler; they do not establish a vulnerability.

## Benign Request Shapes and Controls

Use the synthetic value `synthetic-91234` and the actual documented schema. Send requests only where the asset and technique are explicitly authorized.

```http
POST /fixture HTTP/1.1
Content-Type: application/json

{"user":"synthetic-91234"}
```

```http
POST /fixture HTTP/1.1
Content-Type: application/xml

<user>synthetic-91234</user>
```

Where both forms are supported and testing is authorized, compare equivalent synthetic JSON and XML requests. Note which handler was reached; an echoed body or `415` alone cannot identify parser controls. For SOAP, the equivalent literal belongs in the operation's body field, not a header. For SVG, the equivalent baseline is text in a normal SVG `text` element. For an Office document, look for the literal in the XML part that the existing test actually parses; a successful upload or archive listing does not prove a second parse happened.

- **Literal-value baseline:** establish what ordinary, valid XML does in the recorded parser path.
- **Non-XML control:** compare an existing JSON record or a recorded non-XML handler outcome. A different response does not by itself show evaluation.
- **Malformed XML control:** use pre-existing results to distinguish ordinary parse rejection from XML that is accepted and parsed. An error alone does not demonstrate unsafe resolution.
- **Parser security control:** inspect assertions for DTD rejection and disabled external resolution. Where explicitly authorized, compare the literal baseline with `<!DOCTYPE x [<!ENTITY marker "synthetic-91234">]><x>&marker;</x>`, adapted to the endpoint schema. An expanded marker shows internal entity expansion only, not external entity resolution. Do not use external resources or read files. Record a gap when safe evidence is unavailable.

## Review the Effective Parser Configuration

Trace input provenance through the actual parser constructor, options, and custom resolver. Compare trusted local dependency metadata with the configuration at the call site; defaults vary by library, version and factory. Review separate parser instances in SAML libraries, SOAP services and document workers. One hardened parser does not protect another.

| Stack | Source identifiers and controls to inspect |
|---|---|
| Java | `DocumentBuilderFactory`, `SAXParser`, `XMLReader`, `XMLInputFactory`, `TransformerFactory`; review DTD and external entity settings and restrictions on external DTDs, schemas and stylesheets. |
| PHP | `DOMDocument::loadXML`, `simplexml_load_string`; review entity substitution, DTD loading and the effective libxml loader. |
| .NET | `XmlReader`, `XmlDocument`; inspect `DtdProcessing`, `XmlResolver` and settings passed into downstream readers. |
| Python | `lxml.etree`, `xml.sax`, `xml.etree`; verify the actual parser and entity, DTD, network and custom resolver settings. |
| Ruby and Node.js | `Nokogiri`, `REXML`, `libxmljs`, `xml2js`, `fast-xml-parser`; confirm the actual package, version, options and any wrapper. |

Inspect general and parameter entity handling separately. Check XInclude, schema/import resolution and stylesheet resource handling as distinct controls. A network restriction alone does not prove that local resource access is disabled. Report a configuration defect only when source and configuration connect it to the scoped input path; otherwise record a review lead.

## Validation

1. Review the stored program policy. Check the associated asset locally with `tools/scripts/scope-guard.py` for the applicable action. A scope match alone is not permission to test; stop if the asset or technique is not explicitly authorized.
2. Inspect sanitized evidence under the corresponding `programs/<target>/` folder. Cite the artifact and relevant lines or record IDs, then record the route, media type, parser/version, effective settings and relevant control outcomes. Do not copy sensitive raw requests or responses.
3. Separate observed parsing from a demonstrated configuration defect. Distinguish both from unverified external resolution and downstream impact. Reflection, parsing errors, technology banners and internal entity expansion do not establish a runtime XXE finding. Do not infer severity from the vulnerability class or an unrelated incident.
4. State which evidence would let another reviewer check the conclusion offline: source path and settings, sanitized capture IDs, or existing fixture and assertion IDs. Record the missing evidence and limitations instead of escalating tests.
5. For a reviewed finding, use `tools/scripts/build-report.py` to draft a local report; do not submit it automatically.

## Remediation

- Disable DTD processing and external entity resolution where not needed. If a workflow requires trusted schemas, use an explicit allowlist of bundled resources and deny all other resolution by default.
- Apply the same restrictions at every parser creation site and separately to schemas, includes and transforms. Do not rely on media-type validation, input filtering or a single network setting as a substitute.
- Keep regression coverage for ordinary XML parsing, parser-control configuration, and resolver denial without real file or network access.

## Output Contract

- State the scoped component and input path, the expected control, and what was actually observed.
- Cite the evidence, negative controls and limitations. Label runtime external resolution and downstream impact unverified unless already established by safe evidence; stop below that claim when evidence is missing.
- Give a specific configuration change or defensive test to close the gap.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
