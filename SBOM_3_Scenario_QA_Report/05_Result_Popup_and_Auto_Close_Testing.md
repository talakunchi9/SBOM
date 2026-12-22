# 05 – Result Popup and Auto-Close Testing

**Component Inspected:** [ScanResultDetails.tsx](file:///c:/Users/Dell/Desktop/SBOM/frontend/src/pages/scans/ScanResultDetails.tsx) (Portal modal) & [AppStateContext.tsx](file:///c:/Users/Dell/Desktop/SBOM/frontend/src/context/AppStateContext.tsx#L226-L232) (`addToast`).

| Test Case ID | Scenario | Expected Behaviour | Actual Behaviour Observed | Status |
| :--- | :--- | :--- | :--- | :---: |
| **POPUP-001** | Popup Header Metadata | Displays Application Name, Module Name, Version, Status, Scan Type; keeps Scan ID hidden | `Module: <name>` displayed; `Scan ID` hidden | **PASS** |
| **POPUP-002** | Empty Version Fallback | Displays `'v1.0.0'` when `releaseTag` is empty | Defaults to `'v1.0.0'` | **PASS** |
| **POPUP-003** | Stat Cards & Severity Counts | Displays `Components`, `Findings`, `Critical`, `High`, `Medium`, `Low` accurately | All 6 stat cards render from `job` + fetched `scanComponents`/`scanVulnerabilities` | **PASS** |
| **POPUP-004** | Unique CVE & Dependency Counts | Displays Unique CVE count & Dependency link count if supported | Not displayed in `SingleResults` (only total `Findings` and `Components` count) | **NEEDS CONFIRMATION** |
| **POPUP-005** | Popup Auto-Close Behaviour | Modal remains open until dismissed by user; Toasts auto-close cleanly | `ScanResultDetails` has **no auto-close timer** (stays open); `addToast` auto-closes in **`4000ms`** (`AppStateContext.tsx:229-231`) | **PASS** |
| **POPUP-006** | Close Interactions (`X`, `Escape`, Backdrop) | Close button, `Escape` key, and backdrop click close the modal; inside click does not | Verified in browser: `<X>`, `Escape`, and backdrop click close modal; inside click stays open | **PASS** |
