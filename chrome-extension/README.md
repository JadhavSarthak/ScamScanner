# ScamScanner Chrome Web Extension — Quick Start

## 1. Prerequisites

### Start the Existing Backend
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Set your GEMINI_API_KEY in .env if you want Gemini AI fallback
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Confirm: `http://127.0.0.1:8000/api/v1/health` returns JSON with
`dependencies.ml_model.healthy: true`.

## 2. Load the Unpacked Extension

1. Open Chrome → `chrome://extensions` → enable **Developer mode**.
2. Click **Load unpacked** → select `chrome-extension/`.
3. Confirm **zero manifest errors**, **zero Service Worker console errors**, and the
   toolbar icon appears (**Shield**).
4. Click the extension icon → verify header status pill shows **API Healthy**.

## 3. Demo Walkthrough (Matches Plan Section 8)

### 3.1 Serve the Demo Page Locally
```bash
cd chrome-extension/test-page
python -m http.server 5500 --directory .
```
Open `http://127.0.0.1:5500/phishing-demo.html`.

### 3.2 Verify Each Test Card

| # | Card | Expected Behavior |
|---|------|-------------------|
| 1 | **Fake BESCOM QR** (`upi://mandate?pa=besc0m@okaxis`) | jsQR auto-decodes → blurred → red `[BLOCKED]` badge applied → clicking opens **4-Hour Escrow Hold Simulation Modal** with stripped `pn=BESCOM`. |
| 2 | **Cyrillic Lookalike QR** (`upi://pay?pa=hdfс-refund@okaxis`) | Flags Unicode/mixed-script anomaly and displays exact suspicious codepoint (`U+0441`). Displays stripped `pn` notice. |
| 3 | **Collect Lure Link** (`upi://collect?pa=claimprize99@ybl`) | Red `[BLOCKED]` chip. Clicking immediately opens **4-Hour Escrow Hold Simulation Modal**. |
| 4 | **Legitimate QR** (`upi://pay?pa=chai.corner@okicici`) | Green `[NO KNOWN FLAGS — UNVERIFIED]` badge. Proves low false-positive rate. Never falsely claims "Bank Verified" or "NPCI Authenticated". |

### 3.3 30-Second Forced Pause Modal
- Trigger on a **WARN** / `MEDIUM` card (or enable Demo Drawer overrides with
  `is_new_vpa=true` and `amount=15000`).
- Confirm the `Proceed` button stays **disabled** during the full 30-second countdown.
- After 30s, the button becomes enabled and says **"I understand the risk — Open UPI App"**.

### 3.4 Live 12-Feature ONNX + Async SHAP
1. Click the extension icon → open **Settings** (home menu → Settings).
2. Enable **"Developer Demo Drawer"** (clearly marked with warning banner:
   *For evaluation demos only — never enable for real protection*).
3. Check boxes: `sim_changed_24h`, `is_new_device`, `is_new_vpa`, `is_odd_hour`.
4. Click **Re-scan Page**.
5. Confirm popup shows `ml_prediction.status: "SCORED"` with inference latency in ms
   and async SHAP top-3 waterfall bars loaded from `GET /api/v1/intelligence/shap/{tx_id}`.

### 3.5 Crowdsourced Reporting & 1930 Dossier
1. On any blocked card, click **Report to Forum** → confirm `201 Created`.
2. Submit a duplicate report → friendly `409` message: *"Already reported by this browser"*.
3. Click **Open 1930 Dossier** → opens `${portalBaseUrl}/report-1930?vpa=...&amount=...&tx_id=...` in new tab.

### 3.6 Offline Resilience
1. Stop the backend server (`Ctrl+C`).
2. Reload `phishing-demo.html`.
3. Confirm popup shows **Offline** and local pre-check still flags `COLLECT`/`MANDATE`
   links without throwing uncaught exceptions.

## 4. Directory Structure

```
chrome-extension/
├── manifest.json           # Manifest V3 config
├── background.js           # Service worker: API proxy, cross-origin QR fetch, TTL cache, badge, offline pre-check, message router
├── content.js              # Live DOM firewall: MutationObserver, jsQR scanner, click blocker, badges & modals
├── overlay.css             # Scoped styles for badges, blur overlay, 30s & 4h modals
├── jsQR.js                # Bundled offline jsQR decoder (NO CDN)
├── popup.html              # Home / menu (stats + links to every other page)
├── tab.html                # Scan This Tab (scan summary, detected items, re-scan)
├── check.html              # Quick Check (paste a upi:// URI or VPA, forensic breakdown, SHAP)
├── feed.html               # Threat Feed + manual report form
├── settings.html           # Connection settings + Developer Demo Simulator
├── help.html               # How it works
├── ui.css                  # Shared design system + stylesheet for every page (popup + full-screen modes)
├── ui.js                   # Shared bootstrap: mode detection, status pill, Full Screen button,
│                           #   toasts, relative-time stamps, busy/loading helpers
├── popup.js                # Page controller for ALL pages (dispatches on <html data-page>)
├── popup.css               # Legacy stylesheet (superseded by ui.css, kept for reference)
├── shared/
│   ├── config.js           # Defaults, host→intent_source mapper, ScamCategory list, storage keys
│   └── interventions.js    # 3-tier intervention mapper & offline tier mapping
├── icons/
│   ├── icon16.png
│   ├── icon48.png
│   └── icon128.png
├── test-page/
│   └── phishing-demo.html  # Self-contained demo page with 4 side-by-side test cards + inline generated QRs
└── README.md               # This file
```

### Page navigation

All navigation is plain `<a href="...">`, so it works without JavaScript:

| From | Goes to |
|------|---------|
| Home menu cards | `tab.html`, `check.html`, `feed.html`, `settings.html` |
| Home footer | `help.html` |
| Any page's header logo | `popup.html` (home) |
| Any page's footer | `popup.html` (home) |
| `Full Screen ↗` | the current page in a new tab with `?mode=full` |
| Tab page → **View** | `check.html?uri=<finding>` (auto-analyzes) |
| Tab page → **Report** / Check page → **Report to Forum** | `feed.html?vpa=<payee>` (VPA pre-filled) |

### Page sections

Every page shares the same shell (header with live status pill → panel → footer) and
is built from the same component set in `ui.css`:

| Page | Sections (top → bottom) |
|------|--------------------------|
| **Home** `popup.html` | Hero → live **health bar** (backend, latency, model, last scan) → 4 stat cards → **Recent activity** (last scans from `scanHistory`) → 4 tool cards → footer |
| **Scan This Tab** `tab.html` | Page head (host + title, "updated" stamp) → stat cards → **filter chips** (All/Blocked/Caution/Clear with live counts) → scanning status → detected items → Re-scan → footer |
| **Quick Check** `check.html` | Page head → URI input (+ clear) → example chips → status message → **verdict banner** → forensic card: **risk gauge**, key/value detail rows, stripped-`pn` notice, rule chips, meta row (tx id / latency / age), **SHAP waterfall** → action row (Report / Dossier / Copy) → footer |
| **Threat Feed** `feed.html` | Page head → toolbar (Refresh + report count) → community list → **manual report form** (fields, live character count, validation) → footer |
| **Settings** `settings.html` | Page head → connection card (endpoint fields, Test & save, Reset, live connection chip) → **Demo Simulator** switch + override drawer → about card → footer |
| **Help** `help.html` | Page head → **tier legend** (3 cards) → numbered **steps** → code card → callout → footer |

Live behaviour is wired in `popup.js`: stat counters pop on change (`setCount`),
lists re-render from `chrome.storage` / `background.js`, and success/error feedback
goes through the shared toast host (`window.toast`, injected by `ui.js`).
Full-screen mode (`?mode=full`, or the header button) switches the wider
multi-column grid layouts.

## 5. Development Notes

- **Zero build step** — all files are plain JS/HTML/CSS; load via `chrome://extensions` → **Load unpacked**.
- **No external CDNs at runtime** — `jsQR.js` is bundled locally; all API calls go through `background.js` service worker.
- **`<all_urls>` host-permission justification**: needed by `background.js` to fetch cross-origin QR image bytes without canvas tainting on live webpages, webmail, and WhatsApp Web.
- **Shadow DOM isolation** for all injected modals and QR overlays prevents hostile websites from hiding/restyle warnings or clicking through modals.
- **Honest verification labels**: never display "Verified Merchant" unless `reputation.source_verified === true`.
- **Privacy-safe reporting**: `evidence_metadata.page_origin` strips query strings & fragments.
- **Clean MV3 lifecycle**: no persistent global intervals outside the active 30s modal countdown; clear interval when modal closes.
- **No secrets hardcoded**: `X-API-Key` is empty by default and stored only in `chrome.storage.local` via Settings.

## 6. Unslo UI Cleanup (Applicable to Designs)

If you are applying the unslop-ui skill to UI designs for this extension, here are the key rules that apply:

- **U1**: Delete eyebrow labels (small uppercase text above headings)
- **U2**: Remove decorative numbering ("01 02 03")
- **U3**: Keep subtitles only when they state a concrete fact not already shown
- **U4**: Delete "botsplaining" captions ("Click the button below to get started")
- **U9**: Keep badges only if they reflect actual tracked data
- **U10**: Keep status dots only if bound to real live status
- **U11**: Delete decorative emojis/icons in headings/buttons/KPI labels
- **U12**: Chart titles name the metric, not the chart type
- **U15**: Delete chart scaffolding (frame boxes, dense gridlines, thick axis borders)
- **U21**: Delete arrow glyphs (`→`) on links/buttons
- **U22**: Generic link names ("Click here", "Learn more") → replace with destination

See the `unslop-ui` skill in OpenCode for the full U1–U25 rule set.