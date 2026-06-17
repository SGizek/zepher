# Zepher — Local HTTP/HTTPS Intercepting Proxy

A single-file proxy tool for intercepting, inspecting, and modifying HTTP/HTTPS traffic in real time.

---

## Requirements

- Python 3.10 or higher
- Windows, macOS, or Linux

---

## Installation

### 1. Install dependencies

```bash
pip install mitmproxy PyQt6
```

### 2. Launch Zepher

```bash
python3 zepher.py
```

---

## Setting Up Your Browser

Zepher listens on `127.0.0.1:8080` by default. You need to point your browser at it.

### Firefox (Recommended)

Firefox has its own proxy settings and is the easiest to configure without affecting your whole system.

1. Open **Settings** → scroll to bottom → **Network Settings** → **Settings...**
2. Select **Manual proxy configuration**
3. Set:
   - HTTP Proxy: `127.0.0.1` — Port: `8080`
   - ✅ Check **Also use this proxy for HTTPS**
   - Clear the **No Proxy for** field entirely
4. Click **OK**

### Chrome / Edge (Windows)

Chrome uses Windows system proxy settings — you must change them there.

1. Open **Windows Settings** → **Network & Internet** → **Proxy**
2. Under **Manual proxy setup** toggle it **On**
3. Set:
   - Address: `127.0.0.1`
   - Port: `8080`
4. Click **Save**
5. Fully close and reopen Chrome

### Chrome / Edge (macOS)

1. **System Settings** → **Network** → select your Wi-Fi or Ethernet → **Details** → **Proxies**
2. Check **Web Proxy (HTTP)** → `127.0.0.1` : `8080`
3. Check **Secure Web Proxy (HTTPS)** → `127.0.0.1` : `8080`
4. Click **OK** → **Apply**

---

## Installing the HTTPS Certificate

Without this, HTTPS sites will show a security error or no connection.

### Step 1 — Generate the cert

Start Zepher and click **▶ Start Proxy**. mitmproxy automatically generates a CA certificate the first time it runs. It is saved to:

- **Windows:** `C:\Users\YourName\.mitmproxy\mitmproxy-ca-cert.pem`
- **macOS / Linux:** `~/.mitmproxy/mitmproxy-ca-cert.pem`

### Step 2 — Install the cert

**Easiest method — use mitm.it:**

With the proxy running and your browser pointed at it, navigate to:
```
http://mitm.it
```
Click your operating system, download the cert, and follow the install steps on that page.

---

**Manual install — Windows:**

1. Find `mitmproxy-ca-cert.pem` in `C:\Users\YourName\.mitmproxy\`
2. Double-click it → **Install Certificate**
3. Select **Local Machine** → **Next**
4. Select **Place all certificates in the following store** → Browse → **Trusted Root Certification Authorities**
5. Click **Next** → **Finish**
6. Restart your browser

**Manual install — macOS:**

1. Double-click `~/.mitmproxy/mitmproxy-ca-cert.pem`
2. It opens in **Keychain Access** — find **mitmproxy** in the list
3. Double-click it → expand **Trust** → set **When using this certificate** to **Always Trust**
4. Close the window and enter your password to confirm
5. Restart your browser

**Manual install — Firefox (any OS):**

Firefox uses its own certificate store regardless of the OS.

1. Firefox **Settings** → **Privacy & Security** → scroll to **Certificates** → **View Certificates**
2. Click **Import** → select `mitmproxy-ca-cert.pem`
3. Check **Trust this CA to identify websites** → **OK**
4. Restart Firefox

---

## Verifying It Works

### Test HTTP first (no cert needed)

With the proxy running and browser configured, visit:
```
http://neverssl.com
```
This site never redirects to HTTPS. If it loads and appears in Zepher's session list on the left, your proxy is working correctly.

### Test HTTPS (cert must be installed)

```
https://httpbin.org/get
```
If you see the response in Zepher without a browser security error, HTTPS interception is working.

### Test from the terminal

```bash
curl -x http://127.0.0.1:8080 http://httpbin.org/get
```
If this returns JSON, the proxy is accepting connections.

---

## Troubleshooting

### "ERR_PROXY_CONNECTION_FAILED" in Chrome

Chrome cannot reach the proxy. Check:

1. Zepher's status bar says **● Proxy running on 127.0.0.1:8080**
2. The port is actually open — run in Command Prompt:
   ```cmd
   netstat -an | findstr 8080
   ```
   You should see a `LISTENING` line. If nothing appears, try a different port in Zepher (e.g. `8888`) and update your browser settings to match.
3. Windows Firewall may be blocking Python — go to **Windows Defender Firewall** → **Allow an app** → find Python → check both **Private** and **Public**.

### "You're not connected" / no internet

Your browser proxy settings are not pointing to Zepher correctly. Double-check the address is exactly `127.0.0.1` (not `localhost`) and the port matches what Zepher shows.

### HTTPS sites show a security warning

The mitmproxy CA certificate is not installed or not trusted. Follow the certificate install steps above for your OS and browser.

### `http://mitm.it` says "If you can see this, traffic is not going through mitmproxy"

Traffic is not reaching Zepher. Your browser proxy settings are not saved correctly. Go back through the browser setup steps and make sure you saved/applied the settings, then fully restart the browser.

### Port already in use

If another app is using port 8080, change the port in Zepher's port field before clicking Start Proxy, then update your browser proxy settings to the new port number.

---

## Using Zepher

### Starting and stopping

- Click **▶ Start Proxy** to begin intercepting traffic
- Click **■ Stop Proxy** to stop
- Click **🗑 Clear Sessions** to wipe the session list

### Viewing traffic

Click any request in the left panel to inspect it:

- **Request tab** — method, URL, headers, body
- **Response tab** — status code, headers, body
- **JSON Editor tab** — visual tree editor if the response is JSON

### JSON Tree Editor

When a response contains JSON:

- Expand and collapse nodes in the tree
- **Double-click any value** to edit it inline
- Use **Add Key** / **Remove Key** to modify structure
- Use the **Search** box to find keys or values
- Click **Copy Path** to copy the dot-path of the selected key (e.g. `user.coins`)
- Click **Apply JSON to Response** to save your changes to the session

### Rules Engine

Rules run automatically on every request and response. Go to the **Rules Engine tab** to manage them.

**Add a rule:**

| Field | What to enter |
|---|---|
| Name | Any label for the rule |
| Condition | Select the condition type from the dropdown |
| Condition Value | The value to match against |
| Action | Select what to do when the condition matches |
| Action Value | The value for the action |

Click **Add Rule**. Rules apply in order from top to bottom.

**Example rules:**

| Condition | Value | Action | Action Value | Effect |
|---|---|---|---|---|
| `url_contains` | `/api/user` | `modify_json` | `user.coins=999999` | Sets coins to 999999 in any matching JSON response |
| `status_eq` | `404` | `replace_body` | `{"error": "Not Found"}` | Replaces any 404 response body with custom JSON |
| `method_eq` | `POST` | `log` | *(empty)* | Logs all POST requests to the execution log |
| `url_contains` | `/ads` | `block` | *(empty)* | Kills any request containing /ads in the URL |
| `url_contains` | `httpbin` | `add_header` | `X-Zepher: intercepted` | Injects a custom header into matching requests |
| `json_path_eq` | `user.role==admin` | `add_header` | `X-Admin: true` | Adds header when a specific JSON value matches |

**Enable / disable rules:** Right-click a rule in the table → Toggle Enable/Disable

**Delete a rule:** Select it and click **Delete Selected Rule** or right-click → Delete Rule

**Execution log:** Every rule match is logged at the bottom of the Rules Engine panel with a timestamp.

---

## Useful Test URLs

```
http://neverssl.com              — plain HTTP, good for testing proxy connection
http://mitm.it                   — cert install page (only works through the proxy)
https://httpbin.org/get          — JSON GET response
https://httpbin.org/post         — POST endpoint
https://httpbin.org/json         — nested JSON good for the tree editor
https://httpbin.org/status/404   — trigger a 404 for status rules
https://httpbin.org/headers      — see your injected headers reflected back
```
