# CyberSentinel — Testing Report

**Test type:** Manual functional and static-code checks  
**Target:** Modern desktop/mobile browsers; static Netlify deployment  
**Build system:** None required

## Test cases

| ID | Scenario | Expected result | Verification |
|---|---|---|---|
| T01 | Open `index.html` | Dashboard loads with demo events and no external dependency | Confirmed by source review |
| T02 | Load demo data | Metrics, severity chart, event table and incidents populate | Confirmed by source review |
| T03 | Import valid CSV | Rows parse and render with mapped fields | Confirmed by source review |
| T04 | Import JSON array | JSON objects are normalised and analysed | Confirmed by source review |
| T05 | Import JSON object with `events` or `logs` | Nested records are analysed | Confirmed by source review |
| T06 | Import JSONL | Each non-empty line is parsed as an object | Confirmed by source review |
| T07 | Import plain text | Each non-empty line becomes a log event | Confirmed by source review |
| T08 | Import file larger than 5 MB | Import is rejected with a message | Confirmed by source review |
| T09 | Malformed JSON / unsupported record shape | Error is caught and surfaced | Confirmed by source review |
| T10 | Search and severity filter | Visible event rows update; export follows current filters | Confirmed by source review |
| T11 | Resolve incident | Incident state changes to Resolved for this session | Confirmed by source review |
| T12 | Export CSV | Browser downloads filtered event CSV | Confirmed by source review |
| T13 | Download report | Browser downloads JSON summary and limitations | Confirmed by source review |
| T14 | Clear session | Events and counters reset | Confirmed by source review |
| T15 | Mobile viewport | Sidebar navigation and dashboard reflow responsively | CSS breakpoint included |

## Important verification note
The test cases above were verified by code-path and configuration review, not by running an actual hosted Netlify deployment or a full cross-browser automation suite. Before final submission, deploy to your own Netlify account and manually execute T01–T15 in the target browser. Record the final live URL and screenshots in your submission.

## Known limitations
- No automated unit-test runner is bundled; the project has no package dependencies or build step.
- Rule-based detection may generate false positives/negatives.
- Browser-session data is not persisted after refresh.
- This is not a real network scanner or production SIEM.
