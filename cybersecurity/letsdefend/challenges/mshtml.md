# MSHTML — 2021's 0-Day MSHTML

## 1. Challenge Summary

| Field | Value |
|---|---|
| Platform | LetsDefend |
| Challenge | MSHTML — 2021's 0-Day MSHTML |
| Challenge Author | @Bohan Zhang |
| Challenge Type | Malicious Office Document Analysis / Malware Triage |
| Category | Malware Analysis / File Analysis |
| Artifacts | Four Microsoft Office documents |
| Primary Tools | Didier Stevens' document-analysis utilities and VirusTotal |
| Completion | Completed — 100% (5/5 questions) |
| Badge | MSHTML Analyzer |
| Completed On | July 21, 2026, 02:41 AM |
| Main Finding | Four suspicious Office documents associated with CVE-2021-40444 |

### Completion Evidence

![LetsDefend MSHTML challenge completion screenshot](https://raw.githubusercontent.com/Joaopmsitz/cybersecurity-labs/main/letsdefend/challenges/evidence/mshtml-completion.png)

## 2. Lab Objective and Scope

The objective was to inspect four suspicious Microsoft Office documents, extract the network indicators associated with each sample, and identify the common vulnerability connected to the documents.

The supplied files were located in the challenge environment at:

- \`/root/Desktop/ChallengeFiles/Employee_W2_Form.docx\`
- \`/root/Desktop/ChallengeFiles/Employees_Contact_Audit_Oct_2021.docx\`
- \`/root/Desktop/ChallengeFiles/Work_From_Home_Survey.doc\`
- \`/root/Desktop/ChallengeFiles/income_tax_and_benefit_return_2021.docx\`

The investigation used static document inspection and threat-intelligence correlation. The suspicious files were treated as untrusted artifacts and were not opened in Microsoft Office as part of the static-analysis workflow.

The challenge consisted of five questions and was completed with all answers accepted by the LetsDefend platform.

## 3. Investigation Workflow and Findings

### 3.1 Identify the Document Container Format

The first step in document analysis is to identify the underlying file format rather than relying only on the file extension.

- Office Open XML files such as \`.docx\` are ZIP containers that hold XML parts and embedded objects.
- Legacy binary Office documents such as \`.doc\` commonly use the OLE Compound File Binary Format.

The appropriate parser must match the actual container. Didier Stevens' \`zipdump.py\` can inspect ZIP-based Office Open XML packages, while \`oledump.py\` is designed to inspect OLE compound files and their streams.

A basic inventory of a DOCX sample can be created with:

\`\`\`bash
python3 zipdump.py /root/Desktop/ChallengeFiles/Employees_Contact_Audit_Oct_2021.docx
\`\`\`

The \`-D\` option dumps the contents of the ZIP package so that embedded strings and indicators can be searched.

For a legacy OLE \`.doc\` file, first list the streams with:

\`\`\`bash
python3 oledump.py /root/Desktop/ChallengeFiles/Work_From_Home_Survey.doc
\`\`\`

This format distinction is important: a legacy \`.doc\` file should not automatically be treated as a ZIP-based DOCX package.

### 3.2 Extract the Malicious IP — Employees_Contact_Audit_Oct_2021.docx

The first document was examined for embedded IPv4 addresses.

The ZIP package contents can be searched with Didier Stevens' utilities:

\`\`\`bash
python3 zipdump.py -D /root/Desktop/ChallengeFiles/Employees_Contact_Audit_Oct_2021.docx |
  python3 re-search.py -n -u ipv4
\`\`\`

**Identified indicator:** \`175[.]24[.]190[.]249\`

The address is defanged to prevent accidental navigation.

### 3.3 Extract the Malicious Domain — Employee_W2_Form.docx

The second DOCX artifact was examined for domain names embedded in the document package.

\`\`\`bash
python3 zipdump.py -D /root/Desktop/ChallengeFiles/Employee_W2_Form.docx |
  python3 re-search.py -n -u domaintld
\`\`\`

**Identified indicator:** \`arsenal[.]30cm[.]tw\`

### 3.4 Extract the Malicious Domain — Work_From_Home_Survey.doc

The third artifact used the legacy \`.doc\` extension. Its internal OLE streams were inspected to locate encoded content associated with the external indicator.

The relevant stream was identified as stream 10. Its content was extracted and passed to \`numbers-to-string.py\` for conversion:

\`\`\`bash
python3 oledump.py -s 10 -d /root/Desktop/ChallengeFiles/Work_From_Home_Survey.doc |
  python3 numbers-to-string.py
\`\`\`

**Identified indicator:** \`trendparlye[.]com\`

The stream number is specific to this challenge sample and should not be treated as a fixed location for indicators in other Word documents.

### 3.5 Extract the Malicious Domain — income_tax_and_benefit_return_2021.docx

The fourth DOCX artifact was searched for URL-domain indicators:

\`\`\`bash
python3 zipdump.py -D /root/Desktop/ChallengeFiles/income_tax_and_benefit_return_2021.docx |
  python3 re-search.py -n -u url-domain
\`\`\`

**Identified indicator:** \`hidusi[.]com\`

### 3.6 Correlate the Samples With the Vulnerability

The final challenge question asked for the vulnerability associated with the four document samples.

File hashes can be calculated to support sample identification and threat-intelligence correlation:

\`\`\`bash
sha256sum /root/Desktop/ChallengeFiles/*
\`\`\`

The challenge findings associated the document set with:

**CVE-2021-40444 — Microsoft MSHTML Remote Code Execution Vulnerability.**

CVE-2021-40444 affects the MSHTML engine. The vulnerability was associated with specially crafted Office documents that could reference external content and cause MSHTML to process malicious content, including an ActiveX control, after a user opened the document.

The vulnerability identification answers the challenge's sample-correlation question. The static document findings do not demonstrate that any of the files were opened or that exploitation occurred on an endpoint.

## 4. Challenge Findings and Answers

| Challenge question / finding | Identified answer | Associated artifact |
|---|---|---|
| Malicious IP address | \`175[.]24[.]190[.]249\` | \`Employees_Contact_Audit_Oct_2021.docx\` |
| Malicious domain | \`arsenal[.]30cm[.]tw\` | \`Employee_W2_Form.docx\` |
| Malicious domain | \`trendparlye[.]com\` | \`Work_From_Home_Survey.doc\` |
| Malicious domain | \`hidusi[.]com\` | \`income_tax_and_benefit_return_2021.docx\` |
| Common vulnerability | **CVE-2021-40444** | Four-document sample set |

## 5. Indicators and Artifacts

| Artifact | Indicator type | Identified value |
|---|---|---|
| \`Employees_Contact_Audit_Oct_2021.docx\` | IPv4 address | \`175[.]24[.]190[.]249\` |
| \`Employee_W2_Form.docx\` | Domain | \`arsenal[.]30cm[.]tw\` |
| \`Work_From_Home_Survey.doc\` | Domain | \`trendparlye[.]com\` |
| \`income_tax_and_benefit_return_2021.docx\` | Domain | \`hidusi[.]com\` |
| All four samples | Vulnerability | \`CVE-2021-40444\` |

The domains and IP address are challenge indicators. Their inclusion does not imply that their current ownership, resolution, or threat reputation has been revalidated.

## 6. MITRE ATT&CK Context

CVE-2021-40444 is associated with client-side exploitation of the MSHTML engine. The challenge's static document analysis identified the sample set as associated with this vulnerability, but did not demonstrate that a vulnerable application processed the documents or that exploitation occurred.

| Technique | Name | Status |
|---|---|---|
| [T1203](https://attack.mitre.org/techniques/T1203/) | Exploitation for Client Execution | Vulnerability context only; exploit execution was not observed in this static-analysis challenge. |

T1204.002 (User Execution: Malicious File) is not mapped because the available artifacts do not show a user opening any of the documents. User interaction is part of the broader attack scenario, not an observed event in this lab.

## 7. Investigation Actions Completed

- Located the four Office document samples in the challenge directory.
- Distinguished ZIP-based Office Open XML documents from the legacy OLE-based \`.doc\` artifact.
- Inspected document containers and internal streams using the appropriate Didier Stevens utilities.
- Searched document contents for IPv4 addresses and domain indicators.
- Inspected the relevant stream in the legacy \`.doc\` sample and converted the encoded numeric content.
- Identified one IPv4 address and three domain indicators.
- Used file hashing as part of sample identification and correlation workflow.
- Correlated the document set with CVE-2021-40444.
- Recorded the challenge answers and associated artifacts.
- Completed all five challenge questions.

No suspicious document was intentionally executed, and no malware payload was run as part of the static-analysis workflow.

## 8. Investigation Boundaries and Analyst Notes

- The challenge was completed with all five answers accepted, and the completion badge is retained in the repository.
- The original four document samples and complete command outputs were not retained with the report. The recorded indicators and challenge findings are documented, but the files cannot be independently reprocessed from this repository copy.
- The stream index used for the legacy \`.doc\` sample is specific to that challenge artifact.
- The extracted IP address and domains are challenge indicators; their current threat reputation has not been revalidated.
- The identification of CVE-2021-40444 does not prove that the exploit succeeded against a host.
- No victim interaction, successful code execution, compromised account, command-and-control session, or data exfiltration was established.
- No containment, eradication, or recovery action was performed because the exercise focused on static document analysis.

## 9. Conclusion

The challenge was completed by analyzing four suspicious Office documents, extracting their embedded network indicators, and identifying the common vulnerability associated with the sample set.

The investigation identified the IP address \`175[.]24[.]190[.]249\`, the domains \`arsenal[.]30cm[.]tw\`, \`trendparlye[.]com\`, and \`hidusi[.]com\`, and CVE-2021-40444 as the vulnerability associated with the documents.

The exercise covered Office document container identification, ZIP and OLE stream inspection, indicator extraction, file hashing, and vulnerability correlation. The findings support the challenge's classification of the samples, while the available artifacts do not establish that a victim opened the files or that exploitation succeeded on an endpoint.

**Challenge Result: Completed — 100% (5/5 questions), July 21, 2026.**

**Final Assessment: Four suspicious Office documents associated with CVE-2021-40444 were analyzed, and their network indicators were identified. Successful exploitation or endpoint compromise was not established by the static-analysis findings.**

---

[Back to LetsDefend Challenges](./README.md) · [Back to LetsDefend Investigations](../README.md)
