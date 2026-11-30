# Lab Walkthrough: 2FA Bypass Using a Brute-Force Attack

**Source:** PortSwigger Web Security Academy
**Difficulty:** Expert
**Category:** Authentication — Multi-factor authentication
**Status:** ✅ Solved

**Given credentials:** `carlos : montoya`

---

## 1. Lab Scenario

The application protects logins with a second factor: after submitting a correct username and password, the user is asked for a 4-digit numeric security code (`mfa-code`) before the session is granted access to `/my-account`.

We already have Carlos's valid username and password, but not his 2FA code. The goal is to get into `/my-account?id=carlos` anyway.

---

## 2. The Vulnerability

This is a **brute-forceable 2FA verification code**, caused by two separate weaknesses that combine into one exploitable flaw:

1. **Weak code space with no rate limiting.** The verification code is only 4 digits — a maximum of 10,000 possible values (`0000`–`9999`). With no CAPTCHA, no delay, and no cap on how many codes can be tried, every single value can realistically be submitted in a short automated run.
2. **No account/code lockout, but a session trap.** The one thing standing in the way isn't a lockout on the *code* — it's that entering **two wrong codes in a row logs the session out entirely**, forcing a fresh username/password login before the next guess can even be submitted. This is clearly meant to defeat naive brute-forcing (a plain Intruder attack would die after two attempts because every later request would just hit a "please log in" response instead of the 2FA endpoint).

The real vulnerability is that this session-expiry "defense" can be fully automated away. Burp Suite's **session handling rules + macros** let us tell Burp: *"before you send this request, silently run the login flow again (GET /login → POST /login → GET /login2) and attach the fresh session/CSRF token to my request."* That turns the "you get logged out after 2 bad codes" protection into a non-issue — Intruder simply re-authenticates before every one of the 10,000 guesses. Once that automatic re-login is in place, brute-forcing the 4-digit code becomes trivial and the 2FA step provides no real protection at all.

In short: **the second factor is not actually a second factor** — it can be defeated by scripted/automated guessing because the application does not limit attempts per account, per IP, or per time window, and because the session-expiry control that was meant to stop this can itself be automated around.

---

## 3. Step-by-Step Walkthrough

### Step 1 — Log in and observe the 2FA flow

With Burp's Proxy intercepting traffic, log in as `carlos:montoya`. After submitting valid credentials, the app redirects to a page asking for a 4-digit security code (`POST /login2` with parameter `mfa-code`). Entering two wrong codes logs the session out, forcing a full re-login. This behavior is the trigger for everything that follows — we need Burp to handle re-login automatically.

### Step 2 — Open Session Handling Rules

Go to **Burp → Settings → Sessions**. Under **Session handling rules**, click **Add** to create a new rule.

![Settings > Sessions > Add session handling rule](Images/Lab%2014/01-sessions-settings-add-rule.png)
*Burp's global Settings dialog, Sessions panel. This is where macros and session handling rules — the mechanism used to auto-relogin before every brute-force request — are managed.*

### Step 3 — Add a "Run a macro" action (Details tab)

In the **Session handling rule editor**, stay on the **Details** tab. Under **Rule actions**, click **Add**.

![Rule editor Details tab — Add rule action](Images/Lab%2014/02-rule-editor-details-add-action.png)
*A session handling rule is a sequence of actions Burp runs automatically before issuing a matching request. Here we're about to add the action that runs our login macro.*

### Step 4 — Set the rule's scope to all tools / all URLs

Switch to the **Scope** tab. Under **Tools scope**, the relevant tools (Intruder, Repeater, etc.) are selected, and under **URL scope**, **Include all URLs** is selected so the rule applies no matter which endpoint Intruder is hitting.

![Rule editor Scope tab — Include all URLs](Images/Lab%2014/03-rule-editor-scope-all-urls.png)
*Scoping the rule broadly ensures Burp re-runs the login macro before every request sent by Intruder during the attack, regardless of the exact URL.*

### Step 5 — Configure the "Run a macro" action

Back on the **Details** tab, the **Run a macro** action editor opens. Click **Add** under "Select macro" to open the Macro Recorder and choose which requests make up the login sequence.

![Action editor — Select macro, Add](Images/Lab%2014/04-action-editor-select-macro-add.png)
*This action also keeps "Update current request with parameters matched from final macro response" and "Update current request with cookies from session handling cookie jar" enabled — so the fresh CSRF token and session cookie produced by the macro get stitched into every Intruder request automatically.*

### Step 6 — Build and test the macro

In the **Macro Recorder**, select the three requests that make up a full login:

```
GET  /login     → loads the login form (and a fresh CSRF token)
POST /login     → submits carlos:montoya, redirects to the 2FA page (sets session cookie, returns new csrf)
GET  /login2    → loads the 2FA code-entry page
```

The Macro Editor shows these three items with their host, method, URL, status codes, cookies received, and derived parameters (`session`, `csrf`). Clicking **Test macro** confirms the final response is indeed the 2FA page — proof that the macro successfully logs back in from scratch.

![Macro editor — macro items and Test macro](Images/Lab%2014/05-macro-editor-items-test-macro.png)
*Each time this macro runs, it produces a brand-new valid session cookie and CSRF token, landing exactly at the point where a 4-digit `mfa-code` can be submitted. This is what lets Burp recover from the "you got logged out" trap after every failed guess.*

Click **OK** through the Macro Editor, the Action editor, and the Rule editor to save everything and return to the main Burp window. From this point on, the rule silently re-authenticates as Carlos before any in-scope request.

### Step 7 — Capture the `POST /login2` request and send it to Intruder

With the session handling rule active, submit any 4-digit code once in the browser/Proxy to capture the `POST /login2` request, then send it to **Intruder**. The request body contains the CSRF token and the `mfa-code` parameter we need to brute-force.

![POST /login2 request — csrf and mfa-code parameters](Images/Lab%2014/06-login2-request-mfa-code-param.png)
*The request shown here was replayed outside of Intruder to illustrate the raw request/response: a `400` with `"Invalid CSRF token (session does not contain a CSRF token)"` — a reminder of why the session handling macro (Step 6) must run before every single attempt. Without it, the CSRF token and session cookie go stale after the very first request and every subsequent guess would fail for the wrong reason.*

### Step 8 — Set the payload position and payload type

In Intruder's **Positions** tab, clear the default markers and mark only the `mfa-code` value as the payload position (a **Sniper** attack, single position). In the **Payloads** panel, choose payload type **Numbers**, range **0 to 9999**, step **1**, with **min/max integer digits = 4** (and 0 fraction digits) so every value is zero-padded to 4 digits (`0000`, `0001`, … `9999`) — 10,000 payloads total.

![Intruder Payloads — Numbers, range 0–9999, 4-digit padding](Images/Lab%2014/07-intruder-payloads-numbers-config.png)
*This generates every possible 4-digit MFA code exactly once — the entire guessable keyspace for the second factor.*

### Step 9 — Constrain concurrency with a resource pool

Open the **Resource pool** panel and assign the attack to a custom resource pool with **Maximum concurrent requests = 1**.

![Intruder Resource pool — max concurrent requests = 1](Images/Lab%2014/08-intruder-resource-pool-config.png)
*This is necessary because the session handling macro and Intruder share one session/cookie jar. If multiple requests fired concurrently, each one could trigger its own macro re-login in parallel, and the resulting session cookies/CSRF tokens would race and clobber each other — breaking the synchronization between "freshly logged-in session" and "the specific mfa-code guess sent with it." Running strictly one request at a time (macro → guess → macro → guess …) keeps every attempt valid.*

### Step 10 — Run the attack and find the valid code

Click **Start attack**. Burp works through all 10,000 payloads, re-running the login macro before each one. Almost every response is `200` (still on the 2FA page) or an early `400` (still settling in), but one request — payload `1534` in this run — returns **`302 Found`**, redirecting to `Location: /my-account?id=carlos`.

![Intruder results — 302 Found for the correct code](Images/Lab%2014/09-intruder-results-302-found.png)
*A `302` response with a `Set-Cookie: session=...` and a redirect to `/my-account?id=carlos` is unambiguous proof the correct 4-digit code was found. Everything else in the result set returns `200`/`400` because the code was wrong.*

### Step 11 — Access the account and solve the lab

Right-click the `302` request → **Show response in browser**, copy the generated URL, and open it in the browser (or simply reuse the session cookie Burp just obtained). Navigating to `/my-account` and clicking **My account** confirms access to Carlos's account page, solving the lab.

---

## 4. Why This Works — Technical Summary

| Weakness | Consequence |
|---|---|
| 4-digit numeric MFA code (10,000 possibilities) | Small enough keyspace to exhaustively try in one automated run |
| No per-account/IP rate limiting or exponential backoff on code submission | Nothing throttles or blocks rapid, repeated guesses |
| No CAPTCHA / proof-of-work / device check after failed attempts | Nothing distinguishes a script from a real user |
| Session invalidated after 2 wrong codes (intended as a defense) | Easily automated away using Burp's session handling rules + a login macro, which silently re-authenticates (GET /login → POST /login → GET /login2) before every single guess |
| CSRF token re-issued per session but trusted once attached | Burp's macro extracts the fresh token/cookie from its own login response and injects it into every Intruder request, so the anti-CSRF control never actually blocks the attack |

The net effect: a control that is supposed to add a secret, time-boxed, rate-limited second factor instead behaves like a 4-digit PIN with unlimited retries, because the only throttling mechanism (forced logout) can be scripted around.

---

## 5. Impact

- **Full two-factor authentication bypass** — an attacker who has only stolen/guessed a password (e.g. via phishing, credential stuffing, a data breach, or password reuse) can still fully take over the account, defeating the entire purpose of deploying 2FA.
- **Account takeover** — direct access to the victim's account page and, by extension, whatever sensitive data, functionality, or privileges that account exposes (personal data, payment details, administrative actions, etc.).
- **False sense of security** — the business/security team may believe accounts are protected by MFA and relax other controls (e.g., password policy, monitoring), when in practice the MFA adds negligible protection.
- **Low attacker cost** — the entire attack is a few clicks of configuration in a free/community tool (Burp) and ~10,000 automated HTTP requests; no custom tooling, exploit development, or elevated skill is required beyond configuring session handling and Intruder.
- **Scales to any user** — the same technique applies to every account on the platform, not just the one demonstrated, as long as an attacker has a valid username/password pair.

---

## 6. Root Cause

The application validates the `mfa-code` parameter against the correct value but:
1. Does not limit the number of incorrect attempts per code/session beyond logging the session out (which is trivially automatable away).
2. Does not lock, suspend, or flag the account after repeated incorrect 2FA attempts.
3. Does not rate-limit or delay submissions at the network/IP or account level.
4. Uses a low-entropy, purely numeric, fixed-length (4-digit) code instead of a longer or higher-entropy secret.
5. Does not expire the underlying login/CSRF context quickly enough, or detect that the "same" login session is being recreated thousands of times in rapid succession from a single client.

---

## 7. Recommendations

1. **Lock the account (or at least the 2FA step) after a small number of failed attempts** (e.g., 3–5), requiring a cool-down period, step-up verification (e.g., re-verify via email/SMS), or manual/support unlock — rather than simply bouncing the user back to the login form, which can be scripted around.
2. **Rate-limit and throttle verification attempts** per account, per session, and per source IP, with exponential backoff, independent of whether the session gets reset.
3. **Increase code entropy / reduce guessability.** Use longer codes, alphanumeric codes, or shorter code lifetimes (expire a code after one use or after a short TTL, e.g., 30–60 seconds), combined with limiting total attempts against any single code.
4. **Detect and block automated re-authentication patterns.** Flag abnormally high numbers of login/2FA-verification cycles from the same client, IP, device fingerprint, or in a short time window, and respond with CAPTCHA, additional friction, or temporary IP/account blocking.
5. **Tie 2FA attempts to the original authentication context**, so that re-running the login flow doesn't trivially generate a brand-new, unlimited set of 2FA attempts — e.g., cap total 2FA attempts per *password* authentication event, not per *session*.
6. **Alert and log** on repeated failed 2FA attempts for an account or from a single source, so security teams can detect and respond to brute-force attempts in near-real time.
7. **Consider stronger MFA mechanisms** (TOTP apps, WebAuthn/FIDO2 hardware keys, push notifications) which are far more resistant to brute-force guessing than short numeric codes delivered via a web form.

---

## 8. Conclusion

The lab demonstrates that multi-factor authentication is only as strong as the controls around *how many times* a code can be guessed. A 4-digit numeric code is a small, finite keyspace; without rate limiting or lockout — and especially when the one soft control present (forced session logout) can be automated away with session handling macros — brute-forcing it is fast, cheap, and fully scriptable with off-the-shelf tooling like Burp Suite. The lab was solved by chaining a Burp session handling rule (auto re-login macro) together with an Intruder Sniper attack over all 10,000 possible 4-digit codes, identifying the correct code via its `302` redirect to `/my-account?id=carlos`.

