# CyberSentinel — Cybersecurity Capstone

**A local-first security operations dashboard for log analysis, rule-based threat detection and incident triage.**

Built as a Codomax Cybersecurity Capstone project. The app is a static website and is designed for straightforward deployment to Netlify.

## Live features

- Security event dashboard with total events, detected findings, priority findings and unique source IPs.
- CSV, JSON, JSONL and plain-text log import (5 MB maximum).
- Normalisation of common log-field aliases.
- Rule-based indicators for failed authentication, repeated authentication failures from one IP, privileged account activity, scanning/probing keywords and suspicious executable/script references.
- Severity distribution chart, event search and severity filter.
- Incident queue with resolve action.
- CSV export of filtered events and JSON analysis report.
- Responsive layout and a privacy notice: imported data is processed in the browser and is not uploaded by this app.

## Run locally

No build step, package manager or API key is required.

1. Extract the ZIP.
2. Open `index.html` in a modern browser, or serve the folder with a local static server.
3. For example, with Python installed:

   ```bash
   python -m http.server 8000
   ```

4. Visit `http://localhost:8000`.

## Deploy to Netlify

### Option A — Netlify drag and drop
1. Extract the ZIP on your computer.
2. Open Netlify and choose **Add new site → Deploy manually**.
3. Drag the extracted `CyberSentinel-Capstone` folder (the folder containing `index.html`) into the deploy area.
4. Netlify publishes the static site. No build command is needed; publish directory is `.`.

### Option B — Git repository
1. Create a Git repository and upload the contents of this folder.
2. In Netlify, choose **Add new site → Import an existing project**.
3. Select the repository.
4. Set build command to blank and publish directory to `.`.
5. Deploy.

`netlify.toml` and `_headers` provide basic browser security headers. No server-side functions or environment variables are required.

## Supported input formats

### CSV
The first row must contain column headers. Example:

```csv
timestamp,source_ip,username,event,status,message
2026-12-11T10:00:00Z,198.51.100.23,j.smith,Authentication,Failed,Invalid password
```

### JSON
An array of objects, or an object with an `events` or `logs` array:

```json
[
  {
    "timestamp": "2026-12-11T10:00:00Z",
    "source_ip": "198.51.100.23",
    "username": "j.smith",
    "event": "Authentication",
    "status": "Failed",
    "message": "Invalid password"
  }
]
```

Also supports JSON Lines (`.jsonl`) with one JSON object per line. Plain-text `.txt` files are treated as one event per non-empty line.

Recognised aliases include `time`, `date`, `src_ip`, `ip`, `client_ip`, `user`, `account`, `action`, `type`, `result`, `outcome`, `description`, `details` and `raw`.

## Detection logic

Detections are deterministic heuristics, not a machine-learning classifier or an endpoint/network sensor. Rules inspect text fields for indicators. Three or more failed-authentication records from the same source IP promote matching otherwise-unclassified events to a high-severity repeated-failure finding.

## Important limitations and safe use

- Use only logs from systems you own or are explicitly authorised to assess.
- The app does not scan hosts, enumerate ports, exploit vulnerabilities, query threat-intelligence feeds, validate IP reputation or execute uploaded content.
- IP addresses in the bundled example are reserved documentation ranges and are not live threat actors.
- Rule matches can be false positives or false negatives. A rule match is not proof of compromise.
- The risk assessment panel is a security-control review checklist, not an automated vulnerability scanner.
- Imported log data remains in the current browser session; refreshing the page resets it. Do not upload sensitive production logs to a shared/public computer.
- This project is an educational demonstration and is not a replacement for a SIEM, EDR, vulnerability scanner or professional incident-response process.

## Project structure

```text
CyberSentinel-Capstone/
├── index.html
├── styles.css
├── app.js
├── netlify.toml
├── _headers
├── sample-data/
│   └── security-events.csv
└── docs/
    ├── architecture.md
    ├── testing-report.md
    ├── demo-script.md
    └── submission-checklist.md
```

## Technology

HTML5 · CSS3 · Vanilla JavaScript · Browser File API · Blob downloads · Netlify static hosting.

## License

Educational capstone starter implementation. Add your own name, cohort and submission metadata before publishing.
