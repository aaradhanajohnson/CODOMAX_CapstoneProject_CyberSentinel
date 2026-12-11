# CyberSentinel — Security Architecture

## 1. Purpose and scope
CyberSentinel is a client-side defensive log analysis and incident-triage demonstration. It accepts user-selected log files, normalises records, applies deterministic detection rules and renders findings. It is intentionally a static application with no backend.

## 2. High-level architecture

```text
User
  |
  v
Browser UI (index.html + styles.css)
  |
  v
File import (Browser File API; 5 MB guard)
  |
  v
Parser (CSV / JSON / JSONL / TXT)
  |
  v
Normalisation layer (field aliases + safe defaults)
  |
  v
Detection engine (deterministic heuristic rules)
  |
  +----> Dashboard metrics and severity distribution
  +----> Searchable event table
  +----> Incident queue / resolve state
  +----> CSV export and JSON report
```

## 3. Components
- **Presentation:** semantic HTML, responsive CSS and accessible labels.
- **Input:** browser file picker; no automatic upload or remote submission.
- **Parser:** CSV parser handles quoted cells and escaped quotes; JSON and JSONL are parsed with native JSON parsing; TXT becomes one event per line.
- **Normaliser:** maps common aliases into timestamp, source IP, username, event, status and message.
- **Detection engine:** applies text-based rules and a repeated-failure threshold (three or more failed events from the same source IP).
- **Triage:** each detected event begins as Open and can be marked Resolved in the current session.
- **Reporting:** CSV export for the currently filtered table and JSON report for the complete session.

## 4. Trust boundaries and data handling
The browser is the trust boundary. A user-selected file is treated as untrusted input. The application parses text only; it does not execute file contents. Dynamic values inserted into the event table are HTML-escaped. The file size is capped at 5 MB to reduce accidental browser resource exhaustion. There is no network request, external analytics, database, credential collection or server-side storage.

## 5. Security controls
- HTML escaping for imported values before DOM insertion.
- File extension guidance and maximum file-size check.
- JSON parse errors are caught and displayed as a user-facing import failure.
- Basic static hosting response headers in Netlify configuration.
- No third-party JavaScript dependencies.
- No execution of uploaded scripts or binaries.

## 6. Detection rules and severity
| Indicator | Rule | Severity |
|---|---|---|
| Failed / denied / invalid authentication | Text match across event, status and message | High |
| 3+ failed authentications from one source IP | Grouped failed-event count threshold | High |
| Admin / root / administrator / sudo reference | Text match across username, event and message | Medium |
| Scan / probe / port-sweep reference | Text match across event and message | High |
| PowerShell, cmd.exe or executable/script extension | Text match in message | Medium |
| No match | No rule matched | Info |

These rules are deliberately transparent and can be reviewed or extended. They are indicators, not definitive incident conclusions.

## 7. Deployment architecture
Netlify serves static files from the project root. There is no build pipeline, function runtime, secret, API key or database. The app can also run from a local static web server.

## 8. Future improvements
- Add schema validation and configurable detection thresholds.
- Add test fixtures for additional log formats (e.g. web server and Linux auth logs).
- Add event deduplication and time-window correlation.
- Add role-based access only if a secure backend is introduced.
- Add server-side storage only with authentication, retention controls and an explicit privacy design.
