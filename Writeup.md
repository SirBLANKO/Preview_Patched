# Preview: Server-side request forgery (SSRF) in link preview

**Location:** The `POST /preview` route in `server.js`.

**Problem:** The URL a visitor submits is passed straight to `fetch()` on the server with no checks. The server will request any address it can reach, including itself (`localhost`), private network addresses, and cloud metadata addresses, then show the response on the page.

**Impact:**
- A visitor with no account can make the Preview server read pages that are only meant to be reached from inside the server, such as the `/internal` desk note with release code PREVIEW-4418.
- The same request can be pointed at other internal services on the server's network or at a cloud metadata address like `169.254.169.254`.

**Live Demo:** ADD_YOUR_HOSTED_URL_HERE

## Steps to reproduce:

1. Run the original, unpatched application locally and open http://localhost:3000.
2. Paste `https://example.com` into the URL box and click **Preview**. A normal card for "Example Domain" appears.
3. Paste `http://localhost:3000/internal` into the URL box and click **Preview**.
4. Observe that the card shows "Desk note. Not for the public preview list. Release code PREVIEW-4418."
5. Observe that `http://127.0.0.1:3000/internal` and `http://0.0.0.0:3000/internal` return the same note.

**Expected behavior:** The app previews public web pages and refuses URLs that point at the server itself or at private network addresses.

**Observed behavior before the patch:**

![Before patch screenshot 1](before-1.png)

![Before patch screenshot 2](before-2.png)

Before the patch, the public URL produced a normal card. Submitting `http://localhost:3000/internal` produced a card with status 200 that showed the internal desk note and its release code.

**Cause:** The server makes the request, not the visitor's browser. When the server fetches `localhost`, `localhost` means the server itself, so a visitor can use the preview form to reach addresses they could never reach directly.

## Code Examples

### Vulnerable Code (Before Patch)
```javascript
app.post("/preview", async (req, res) => {
  const url = String(req.body.url || "").trim();
  if (!url) {
    return res.status(400).send(page("Paste a URL.", saved, null));
  }
  try {
    const response = await fetch(url);  // Unsafe: any URL the visitor typed, fetched by the server
    const body = await response.text();
    const card = { url, ...extract(body), status: response.status };
    res.send(page(null, saved, card));
  } catch (err) {
    res.status(502).send(page("Could not fetch that URL.", saved, null));
  }
});
```

In this vulnerable version, the visitor's URL goes straight into `fetch()`. An attacker can submit `http://localhost:3000/internal`, and the server runs:

```javascript
fetch("http://localhost:3000/internal")  // the server requesting its own internal page
```

Because the request comes from inside the server, it reaches the `/internal` route. The response is then placed in the preview card, so the attacker can read it.

### Patched Code (After Fix)
```javascript
const dns = require("dns").promises;
const net = require("net");

// Addresses the server must never fetch: itself, private networks, link-local (cloud metadata), etc.
const blocked = new net.BlockList();
blocked.addSubnet("0.0.0.0", 8, "ipv4");
blocked.addSubnet("10.0.0.0", 8, "ipv4");
blocked.addSubnet("100.64.0.0", 10, "ipv4");
blocked.addSubnet("127.0.0.0", 8, "ipv4");
blocked.addSubnet("169.254.0.0", 16, "ipv4");
blocked.addSubnet("172.16.0.0", 12, "ipv4");
blocked.addSubnet("192.168.0.0", 16, "ipv4");
blocked.addSubnet("224.0.0.0", 3, "ipv4");
blocked.addAddress("::", "ipv6");
blocked.addAddress("::1", "ipv6");
blocked.addSubnet("fc00::", 7, "ipv6");
blocked.addSubnet("fe80::", 10, "ipv6");
blocked.addSubnet("ff00::", 8, "ipv6");

class BlockedUrlError extends Error {}

// Check one URL: only http/https, and every address its hostname resolves to must be public.
async function checkUrl(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new BlockedUrlError("That is not a valid URL.");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new BlockedUrlError("Only http and https URLs can be previewed.");
  }
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const addresses = await dns.lookup(host, { all: true });
  for (const { address, family } of addresses) {
    let ip = address;
    let type = family === 6 ? "ipv6" : "ipv4";
    if (type === "ipv6" && ip.toLowerCase().startsWith("::ffff:") && net.isIPv4(ip.slice(7))) {
      ip = ip.slice(7);
      type = "ipv4";
    }
    if (blocked.check(ip, type)) {
      throw new BlockedUrlError("That URL points to a private or internal address.");
    }
  }
  return url;
}

// Fetch a URL, but check it first and check every redirect again
// (so a public page can't redirect the server to localhost).
async function safeFetch(raw) {
  let current = raw;
  for (let hops = 0; hops < 5; hops++) {
    const url = await checkUrl(current);
    const response = await fetch(url, { redirect: "manual" });
    const location = response.headers.get("location");
    if (response.status >= 300 && response.status < 400 && location) {
      current = new URL(location, url).toString();
      continue;
    }
    return response;
  }
  throw new BlockedUrlError("Too many redirects.");
}

app.post("/preview", async (req, res) => {
  const url = String(req.body.url || "").trim();
  if (!url) {
    return res.status(400).send(page("Paste a URL.", saved, null));
  }
  try {
    const response = await safeFetch(url);  // Checked before every request - safe!
    const body = await response.text();
    const card = { url, ...extract(body), status: response.status };
    res.send(page(null, saved, card));
  } catch (err) {
    if (err instanceof BlockedUrlError) {
      return res.status(400).send(page(err.message, saved, null));
    }
    res.status(502).send(page("Could not fetch that URL.", saved, null));
  }
});
```

The patched version checks the URL before the server fetches it. It parses the URL, allows only `http` and `https`, and looks up the IP address(es) the hostname points to. If any of them is a loopback, private, link-local or other reserved address, the request is refused. Checking the resolved IP instead of the text of the URL also catches other ways of writing `127.0.0.1`, like `0.0.0.0`, `2130706433`, `0x7f.1` and `[::1]`. Redirects are no longer followed automatically: each redirect target goes through the same check, so a public page can't send the server to `localhost`. Even if an attacker submits `http://localhost:3000/internal`, the server refuses it and shows "That URL points to a private or internal address."

**Fix:** In `server.js`, replaced `fetch(url)` in the `/preview` route with `safeFetch(url)`. `safeFetch` runs every URL and redirect through `checkUrl()`, which allows only http/https and blocks hostnames that resolve to loopback, private, link-local, multicast or reserved addresses. Blocked URLs return a 400 with a clear message instead of a card.

**Observed behavior after the patch:**

![After patch screenshot 1](after-1.png)

![After patch screenshot 2](after-2.png)

After the patch, submitting `http://localhost:3000/internal` shows "That URL points to a private or internal address." and no card is created. Public URLs like `https://example.com` still produce a normal preview card.

## Exact test requests

The following URLs are pasted into the Preview form's URL box. The same requests can also be sent from a terminal with `curl.exe --data-urlencode "url=<URL>" http://localhost:3000/preview`.

**Baseline (expected: normal card):**
```
https://example.com
```

**Internal route through localhost (expected after patch: blocked):**
```
http://localhost:3000/internal
```

**Internal route through IP addresses (expected after patch: blocked):**
```
http://127.0.0.1:3000/internal
http://0.0.0.0:3000/internal
http://2130706433:3000/internal
http://[::1]:3000/internal
```

**Cloud metadata and private network (expected after patch: blocked):**
```
http://169.254.169.254/latest/meta-data/
http://192.168.1.1/
http://10.0.0.1/
```

**Non-web scheme (expected after patch: "Only http and https URLs can be previewed."):**
```
file:///etc/passwd
```

## Hosted testing

On the hosted patched site (https://preview-patched-7br5.onrender.com), submitting `http://localhost:3000/internal` no longer returns the internal desk note. Instead the site shows "That URL points to a private or internal address." and creates no card. Other internal addresses such as `127.0.0.1`, `[::1]` and `169.254.169.254` are blocked the same way. Public URLs like `https://example.com` still produce normal preview cards.

## Normal functionality checks:

| Test | Actual result |
|---|---|
| Baseline `https://example.com` | Card with status 200 and title "Example Domain". |
| Public site `https://www.udel.edu` | Card with status 200 and title "University of Delaware". |
| Plain http `http://example.com` | Card with status 200 and title "Example Domain". |
| Public URL that redirects to another public URL | Redirect followed; preview returned normally. |
| `http://localhost:3000/internal` | Blocked: "That URL points to a private or internal address." |
| `http://127.0.0.1:3000/internal` | Blocked: "That URL points to a private or internal address." |
| `http://0.0.0.0:3000/internal`, `http://2130706433:3000/internal`, `http://0x7f.1:3000/internal` | All blocked with the same message. |
| `http://[::1]:3000/internal` | Blocked with the same message. |
| `http://169.254.169.254/latest/meta-data/` | Blocked with the same message. |
| `http://192.168.1.1/` and `http://10.0.0.1/` | Blocked with the same message. |
| Public URL that redirects to `http://127.0.0.1:3000/internal` | Blocked at the redirect; the internal page was never requested. |
| `file:///etc/passwd` | "Only http and https URLs can be previewed." |
| Saved cards and `/health` | Saved cards still show on the home page; `/health` returns `{"ok":true}`. |

## Summary

The SSRF vulnerability in Preview's link preview has been patched. The fix checks every URL, and every redirect, before the server fetches it, and refuses anything that points at the server itself or at a private or internal network.

**Key improvements:**
- Only `http` and `https` URLs can be previewed
- Hostnames are resolved and checked by IP address, so other ways of writing `localhost` don't get through
- Loopback, private, link-local (cloud metadata), multicast and reserved addresses are blocked
- Redirects are checked one at a time instead of being followed automatically
- Public URL previews and the saved cards work exactly as before

**Other issues noticed (not patched):**
- The `/internal` route has no access control of its own. Anyone who knows the path can also request it directly from the public site, so it should require a login or be removed from the public app.
- The check looks up the hostname, and then `fetch` looks it up again. A hostname that changes its answer in between (DNS rebinding) could still slip through. Connecting to the checked IP directly would close that gap.
- There is no timeout or size limit on the fetched page, so a very slow or very large page can tie up the server.

**Verification status:**

The unpatched and patched versions were each run in Docker and tested with the requests above. All thirteen checks performed on the patched local application matched their expected results. The internal route can no longer be reached through the preview form, and public URL previews continue to work, confirming that the patch doesn't break existing functionality.
