# Phishing Email

## 1. Challenge Summary

| Field | Value |
|---|---|
| Platform | LetsDefend |
| Challenge | Phishing Email |
| Challenge Author | @Fuuji |
| Challenge Type | Email Analysis / Phishing Investigation |
| Artifact | \`paypal.eml\` |
| Primary Tools | Raw email header inspection and VirusTotal |
| Completion | Completed — 100% (5/5 questions) |
| Badge | Phishing Analyzer |
| Completed On | December 13, 2026, 09:51 PM |
| Main Finding | PayPal impersonation through a German-language reward-themed phishing email containing a suspicious link |

### Completion Evidence

![LetsDefend Phishing Email challenge completion screenshot](https://raw.githubusercontent.com/Joaopmsitz/cybersecurity-labs/main/letsdefend/challenges/evidence/phishing-email-completion.png)

## 2. Lab Objective and Scope

The objective was to investigate a suspicious email impersonating PayPal, determine whether the sender identity was legitimate, inspect the message's authentication information, extract the embedded URL, and assess the URL's reputation.

The supplied \`paypal.eml\` message was written in German and used an alleged reward as its social-engineering pretext. The investigation focused on the raw email headers, the displayed sender identity, the envelope sender information, the sending IP, and the destination URL.

The challenge was completed with all five questions accepted by the LetsDefend platform.

## 3. Investigation Workflow and Findings

### 3.1 Inspect the Email Headers

The displayed sender name was designed to resemble PayPal:

\`\`\`text
?P.A.Y.P.A.L?
\`\`\`

However, the raw headers showed unrelated sender infrastructure.

| Header / Field | Observed value |
|---|---|
| Display Name | \`?P.A.Y.P.A.L?\` |
| From Address | \`IHKH0MFEWW@kodehexa.net\` |
| Return-Path | \`bounce@rjttznyzjjzydnillquh.designclub.uk.com\` |
| Sender IP | \`134.195.196.43\` |
| SPF Result | PASS |

The From address used \`kodehexa.net\`, and the Return-Path used \`designclub.uk.com\`. Neither domain represented the displayed PayPal identity.

The mismatch between the displayed brand and the underlying sender information was a strong phishing indicator.

### 3.2 Interpret the SPF Result

The Received-SPF header identified the connecting IP:

\`\`\`text
client-ip=134.195.196.43
\`\`\`

The recorded SPF result was:

\`\`\`text
spf=pass
\`\`\`

SPF PASS means that the sending IP was authorized by the SPF policy of the envelope sender domain used for that check. It does **not** prove that the message is legitimate, that the display name is authentic, or that the sender represents PayPal.

In this sample, the sending infrastructure was authorized for an unrelated envelope-sender domain. The SPF result therefore did not resolve the impersonation indicators.

### 3.3 Extract the Embedded URL

The message body contained the following hyperlink:

\`\`\`text
hxxps://storage[.]googleapis[.]com/hqyoqzatqthj/aemmfcylvxeo.html
\`\`\`

The destination host was:

\`\`\`text
storage.googleapis.com
\`\`\`

The URL was defanged in this report to prevent accidental navigation. The specific URL, rather than the entire hosting provider, was the object of the reputation investigation.

### 3.4 Review the VirusTotal Results

The specific URL was submitted to VirusTotal during the challenge. The report reviewed contained these results:

| Field | Result |
|---|---|
| Detection ratio | 7/92 |
| HTTP status | 200 |
| Content type | \`text/html\` |
| Associated hosting IP | \`74.125.201.207\` |
| ESET classification | Suspicious |
| Report timestamp | 2026-09-25 13:35:02 UTC |

Multiple security vendors classified the specific URL as phishing, malware, or malicious. ESET also classified it as suspicious.

The HTTP 200 response indicated that the resource was accessible when the report was generated. A successful HTTP response does not indicate that the content is safe.

**Infrastructure distinction:** \`storage.googleapis.com\` is a legitimate Google Cloud Storage endpoint. The investigation concerned the specific object hosted at the URL path, not the reputation of Google's entire cloud infrastructure.

The IP \`74.125.201.207\` was associated with the hosting endpoint in the VirusTotal report. It was not the sender IP identified in the email headers.

[Open the VirusTotal URL report](https://www.virustotal.com/gui/url/2368524c407021cc9f6ff8b7ef333dd74bcc0a41ad6b23bf6d454aa1ae95722d/details).

### 3.5 Correlate the Phishing Indicators

The phishing verdict was supported by multiple indicators considered together:

- The displayed sender name impersonated PayPal.
- The From address used an unrelated domain.
- The Return-Path used a separate, unrelated domain.
- The SPF-authenticated sending infrastructure did not establish a legitimate PayPal identity.
- The message contained a reward-themed social-engineering pretext in German.
- The embedded link led to a specific resource that received multiple malicious classifications.

The legitimate cloud-hosting domain was not treated as malicious in its entirety; the suspicious URL object was the focus of the assessment.

## 4. Challenge Findings and Answers

| Challenge finding / question | Identified answer | Supporting evidence |
|---|---|---|
| Displayed sender identity | \`?P.A.Y.P.A.L?\` | From display-name field |
| Actual From address | \`IHKH0MFEWW@kodehexa.net\` | Raw email header |
| Return-Path | \`bounce@rjttznyzjjzydnillquh.designclub.uk.com\` | Raw email header |
| Sender IP | \`134.195.196.43\` | Received-SPF header |
| SPF result | **PASS** | Received-SPF header; authorizes sending for the envelope domain, not the PayPal identity |
| Embedded URL host | \`storage.googleapis.com\` | Extracted from the message body |
| VirusTotal detection ratio | **7/92** | URL reputation report |
| Challenge classification | **True Positive — Phishing Email** | Correlated sender, message, and URL indicators |

## 5. Indicators and Artifacts

| Type | Value | Context |
|---|---|---|
| Display Name | \`?P.A.Y.P.A.L?\` | PayPal impersonation |
| From Address | \`IHKH0MFEWW@kodehexa.net\` | Unrelated sender domain |
| Return-Path | \`bounce@rjttznyzjjzydnillquh.designclub.uk.com\` | Envelope sender domain |
| Sender IP | \`134.195.196.43\` | Identified in Received-SPF |
| SPF Result | PASS | Authorization for the envelope sender domain |
| URL Domain | \`storage.googleapis.com\` | Legitimate cloud-hosting domain |
| Suspicious URL | \`hxxps://storage[.]googleapis[.]com/hqyoqzatqthj/aemmfcylvxeo.html\` | Specific hosted resource investigated |
| VirusTotal Detection | 7/92 | Result recorded during the challenge |
| Hosting IP in VirusTotal report | \`74.125.201.207\` | Associated with the URL hosting endpoint |

## 6. MITRE ATT&CK Mapping

| Technique | Name | Lab evidence and interpretation |
|---|---|---|
| [T1566](https://attack.mitre.org/techniques/T1566/) | Phishing | The suspicious email impersonated a trusted brand and included a malicious link. The sample supports the general phishing technique, but does not establish that the message was targeted at a specific individual, company, or industry; therefore, the more specific T1566.002 sub-technique is not asserted. |

## 7. Investigation Actions Completed

- Opened and examined the supplied \`paypal.eml\` sample.
- Inspected the raw email headers instead of relying on the displayed sender name.
- Extracted the From address, Return-Path, sending IP, and SPF result.
- Interpreted the SPF PASS result in the context of the envelope sender domain.
- Extracted and defanged the embedded URL.
- Submitted the specific URL to VirusTotal.
- Reviewed the detection ratio, HTTP status, content type, vendor classifications, and associated hosting IP.
- Distinguished the legitimate Google Cloud Storage hostname from the suspicious hosted resource.
- Correlated sender identity, email content, and URL reputation indicators.
- Completed all five challenge questions.

No actual mail gateway blocking, endpoint containment, user notification, or credential reset was performed as part of this training challenge.

## 8. Investigation Boundaries and Analyst Notes

- SPF PASS validates authorization according to the envelope sender domain's SPF policy; it does not authenticate the displayed PayPal identity.
- The URL reputation result reflects the VirusTotal report timestamp shown above. It should not be treated as a live reputation verdict.
- The hosting IP is associated with the URL's hosting endpoint in the report; it is not the source IP of the email.
- The use of Google Cloud Storage does not make the entire provider domain malicious.
- The available challenge evidence does not establish that a recipient clicked the link, entered credentials, downloaded a file, or suffered account compromise.
- The original \`paypal.eml\` file and complete raw analysis outputs were not retained with the repository report. The recorded header values and challenge findings are documented here, but the sample cannot be independently re-parsed from this repository copy.

## 9. Conclusion

The challenge was completed by examining a suspicious email that impersonated PayPal and contained a reward-themed message in German. Raw header analysis revealed that the displayed identity did not match the underlying From address or Return-Path. The Received-SPF result was PASS, but it applied to the envelope sender domain and did not establish a legitimate PayPal origin.

The embedded URL pointed to a specific Google Cloud Storage resource that received multiple malicious classifications in the VirusTotal report reviewed during the challenge. The investigation distinguished the suspicious hosted object from the legitimate cloud-hosting provider.

**Challenge Result: Completed — 100% (5/5 questions), December 13, 2026.**

**Final Assessment: True Positive — Phishing Email. PayPal impersonation and a suspicious hosted URL were identified. Successful user interaction or credential compromise was not established by the available challenge evidence.**

---

[Back to LetsDefend Challenges](./README.md) · [Back to LetsDefend Investigations](../README.md)
