# Authorized API Inspector Suite

This package contains two local tools for examining API traffic on websites **you own or are explicitly authorized to test**. Both tools show redacted request metadata, filter captured records, and export selected records as local JSON. They do not send captured data to a server, replay requests, intercept traffic, bypass authentication, circumvent access controls, or obtain restricted data.

> **Responsible use.** Network records can contain personal data, proprietary information, and access credentials. Use these tools only for authorized security testing, development, debugging, or support work. Redaction reduces accidental disclosure but is not a substitute for carefully reviewing every export before sharing it.

## Included tools

| Tool | Best for | Capture model | Response-body behavior |
|---|---|---|---|
| `desktop_inspector` | A self-contained local workflow and an isolated browser profile. | Opens a separate Chromium session through Playwright and observes traffic you create there. | **Withheld**; the desktop app stores only redacted request/response metadata and redacted request-body previews. |
| `browser_addon` | Inspecting the currently open tab in a Chromium-based browser. | Adds an API Inspector panel inside Developer Tools using the browser’s DevTools network API. [1] | **Off by default**; you can opt in to small textual previews, capped at 64 KB and redacted locally. |

The browser DevTools API can expose completed requests and HAR-style records for the inspected tab. Requests that occurred before the panel opened may not be available; reload the authorized page after opening the panel to observe its initial traffic. [1]

## Desktop inspector setup

The standalone inspector needs Python 3.10+, Tk support, and Playwright’s managed Chromium binary. Playwright supports page-level request and response monitoring, which is the basis for the tool’s isolated capture session. [2]

```bash
cd desktop_inspector
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
python3 -m playwright install chromium
chmod +x run.sh
./run.sh
```

If Tk is absent on Debian/Ubuntu, install it once with the following command:

```bash
sudo apt-get update
sudo apt-get install -y python3-tk
```

In the desktop GUI, enter an authorized `http://` or `https://` URL and select **Start capture**. A separate browser opens. Browse and interact normally in that session; requests appear in the table after they finish. You can select records, review their redacted metadata, and export selected records to JSON.

## Browser add-on installation

The extension is intentionally an unpacked developer add-on rather than a store-distributed extension. This keeps the code reviewable and avoids any remote service.

1. Extract the delivered archive.
2. Open `chrome://extensions` in a current Chromium-based browser.
3. Enable **Developer mode**.
4. Select **Load unpacked** and choose the extracted `browser_addon` folder.
5. Navigate to an authorized website, open Developer Tools, and select **API Inspector**.
6. Reload the page after opening the panel if you need to capture its initial requests.

The supplied manifest sets a minimum Chromium version of **151**, which supports the Promise-style DevTools content methods used for the optional response preview. [1]

## Redaction and export behavior

The tools redact common credential-related names such as `authorization`, `cookie`, `token`, `password`, `secret`, `session`, and `api_key` from query parameters, headers, and JSON-like request/response previews. Opaque non-JSON bodies are withheld instead of being shown verbatim. The redaction model is deliberately conservative: a field or object with a credential-related name may be entirely replaced with `[REDACTED]`.

| Feature | Desktop inspector | Browser add-on |
|---|---|---|
| Capture control | Start/stop the separate local browser session. | Toggle capture for the inspected tab. |
| Filter | URL, method, status, or resource type. | URL, method, status, or resource type. |
| Sensitive fields | Redacted before display and export. | Redacted before display and export. |
| Response previews | Not captured. | Deliberate opt-in only; textual previews no larger than 64 KB. |
| Export | Selected records to JSON. | Selected records to JSON. |
| Remote storage/transmission | None. | None. |

## Validation performed

The desktop source passed five automated tests covering URL, header, and nested JSON redaction; opaque-body withholding; and the metadata capture callback. The desktop source, shell launcher, extension manifest, and extension JavaScript passed static syntax checks. Full interactive GUI validation requires a graphical desktop; the sandbox used to assemble this package is headless.

## Project layout

```text
api-traffic-inspector/
├── README.md
├── desktop_inspector/
│   ├── api_inspector.py
│   ├── redaction.py
│   ├── requirements.txt
│   ├── run.sh
│   └── test_desktop_inspector.py
└── browser_addon/
    ├── manifest.json
    ├── devtools.html
    ├── devtools.js
    ├── panel.html
    ├── panel.css
    ├── panel.js
    └── README.md
```

## References

[1]: https://developer.chrome.com/docs/extensions/reference/api/devtools/network "chrome.devtools.network API"
[2]: https://playwright.dev/python/docs/network "Playwright Python network monitoring"
