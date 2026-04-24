# PrivacyScope — Extension Privacy Scanner

**See exactly what your browser extensions can access — before and after you install them.**

PrivacyScope scans your installed Chrome extensions for privacy risks and flags dangerous permission combinations in plain English. It also shows a risk badge on the Chrome Web Store before you install anything new.

---

## Features

- **Instant risk scan** — scores every installed extension by its declared permissions
- **Plain-English flags** — translates technical permission names into what they actually mean ("Can read every page you visit", "Can access your login sessions")
- **AI extension detection** — deeper analysis for AI-powered extensions that may send page content to external servers
- **CWS pre-install badge** — shows a risk indicator (🚨 `!!` / ⚠️ `!` / ⚡ `~` / ✓) on the extension icon when you browse the Chrome Web Store
- **Permission chips** — displays each extension's raw declared permissions so you can verify flags yourself
- **Trust marking** — mark known-safe extensions to reduce noise
- **New permission alerts** — notifies when an extension gains new permissions since your last scan
- **No data collection** — all analysis runs locally; nothing leaves your device

---

## How it works

PrivacyScope reads extension metadata via Chrome's `management` API — the same data source as `chrome://extensions`. No web page content is accessed. No external servers are contacted (except Google's own CRX download CDN for the pre-install badge feature).

Each permission is scored based on its potential for harm:

| Permission | Risk | Score |
|-----------|------|-------|
| `<all_urls>` | Can read every website you visit | +20–35 |
| `cookies` | Can access your login sessions | +25 |
| `debugger` | Developer-level browser control | +30 |
| `history` | Can see your full browsing history | +20 |
| `clipboardRead` | Can read anything you copy | +15 |
| `nativeMessaging` | Can communicate with installed programs | +30 |

Score thresholds: **≥60** → Action needed · **35–59** → Review recommended · **15–34** → Worth knowing · **<15** → Looks safe

---

## Installation

### Chrome Web Store
*Coming soon*

### Developer mode
1. Clone or download this repository
2. Open `chrome://extensions`
3. Enable **Developer mode** (top right)
4. Click **Load unpacked** and select the `PrivacyScope` folder

---

## Permissions used

| Permission | Why |
|-----------|-----|
| `management` | Read installed extensions and their declared permissions |
| `storage` | Persist scan results and trusted extension list locally |
| `webNavigation` | Detect Chrome Web Store page visits for pre-install badge |
| Host permissions (Google CDN) | Download extension packages for pre-install analysis |

---

## Privacy

PrivacyScope requests **zero host permissions for arbitrary websites** and cannot read web page content. Scan results are stored locally in `chrome.storage.local`. No analytics, no telemetry, no server we operate.

The only external requests made are to Google's extension update servers (`clients2.google.com`, `storage.googleapis.com`, etc.) when you browse a Chrome Web Store detail page — the same servers Chrome itself uses to install extensions.

---

## Part of the Scope series

Tools that surface the data that was always there but never clearly shown:

| Extension | Description |
|-----------|-------------|
| [RentScope](https://chromewebstore.google.com/detail/rentscope/lhgggajcahibbnifenmmnbjlinpldiea) | Fair Market Rent overlay on Zillow & Apartments.com |
| [CarScope](https://chromewebstore.google.com/detail/carscope/bgngcnkdeegfjgfblhdkiclomcneiaoj) | Used car pricing & recall check on CarGurus |
| [StayScope](https://chromewebstore.google.com/detail/stayscope/khmhjiafkapmhakmpfcgmgikkffejnpm) | Neighborhood search for Airbnb & Booking.com |
| [JobScope](https://chromewebstore.google.com/detail/jobscope/lnkcahmoclihapgokdjakfjjnlhcmgfe) | H-1B salary data on LinkedIn & job boards |

---

## Developer

Made by [Risa Studio](https://yccc777.github.io/risa-studio/)

---

## License

MIT
