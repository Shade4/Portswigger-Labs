# Common Obstacles to Exploiting Path Traversal

## Overview

Many developers know that user input in a file path is risky, so they add a defense. A common one is to look for traversal sequences such as `../` and stop them.

These filters usually take one of two forms:

| Defense | What it does | Example input | Result |
|---|---|---|---|
| **Blocking** | Rejects the whole request if it contains `../` | `../../../etc/passwd` | Error returned |
| **Stripping** | Deletes `../` and continues with what is left | `../../../etc/passwd` | Becomes `etc/passwd` |

Both focus on *what the input looks like* rather than *which file the server ends up opening*. That gap is why they can often be bypassed.

---

## Bypass: Using an Absolute Path

A **relative path** is followed from the current or base folder. An **absolute path** starts at the filesystem root (`/`) and names the exact location.

| Type | Example |
|---|---|
| Relative | `../../../etc/passwd` |
| Absolute | `/etc/passwd` |

If the application only filters `../`, an attacker may not need it at all:

```text
https://insecure-website.com/loadImage?filename=/etc/passwd
```

The input contains no traversal sequence, so the filter has nothing to catch.

### In simple terms

A guard is told: *"Don't let anyone walk backwards out of the library."* A visitor doesn't walk backwards. They simply hand over the full address of the manager's office, and the guard sees nothing wrong.

### Why it works

It depends on how the code joins the base folder and the filename. In Python, an absolute second argument **replaces** the base folder:

```python
import os

BASE_DIR = "/var/www/images"

def vulnerable_path(filename):
    if "../" in filename:
        raise ValueError("Traversal blocked")
    return os.path.join(BASE_DIR, filename)

vulnerable_path("218.png")      # /var/www/images/218.png
vulnerable_path("/etc/passwd")  # /etc/passwd
```

This does not happen everywhere. Plain string concatenation would produce `/var/www/images//etc/passwd`, which stays inside the images folder. The bypass works when the file API treats the input as a complete path, or when no base folder is added in front of it.

---

## Real-World Example: Icinga Web 2 (CVE-2022-24716)

**Icinga Web 2** is the web interface for the Icinga monitoring system. In 2022, researchers at SonarSource reported a flaw that let **unauthenticated** users read files from the server.

- **Cause:** The code that serves static library files added the requested path to the library's asset folder without checking the result. One library had an **empty** asset folder, so the requested path came entirely from the user.
- **Proof of concept:** No `../` was needed. The system path was simply placed after the library name:

  ```text
  /lib/icinga/icinga-php-thirdparty/etc/hosts
  ```

- **Impact:** An attacker could read any file the web server had access to, including configuration files containing database credentials.
- **Fix:** Versions 2.8.6, 2.9.6 and 2.10 resolve the full path with `realpath()` and then check that it is still inside the expected folder.

**Lesson:** A path can reach the filesystem root without a single `../`.

---

## Lab: File Path Traversal, Traversal Sequences Blocked with Absolute Path Bypass

### Lab Objective

This lab blocks traversal sequences like `../`, but it does not stop an absolute path. The goal is to retrieve the contents of `/etc/passwd` by giving the `filename` parameter an absolute path instead.

![Lab Overview](Images/Lab%202/View-details-click-button.jpg)

### Step 1: Capture the Request

I opened the product page, turned on **Intercept** in Burp Suite, and clicked on a product image. This captured the image-loading request, which I sent to the **Repeater** tab for easier testing.

![Intercepting and Sending the Request to Repeater](Images/Lab%202/intercept-on-and-sending-request-to-repeater.jpg)

### Step 2: Exploit the Vulnerability

The original request contained a parameter such as:

```text
filename=61.jpg
```

I changed its value to an absolute path, with no traversal sequence at all:

```text
filename=/etc/passwd
```

![Changing the Parameter to an Absolute Path](Images/Lab%202/changing-the-location-to-directory-traversal.jpg)

### Step 3: Confirm the Result

I sent the modified request. The server's filter only looked for sequences like `../`, so it let the absolute path through unchanged. The response contained the contents of `/etc/passwd`, confirming the bypass.

---

## Prevention

Check the **final resolved path**, not the text the user typed.

```python
from pathlib import Path

BASE_DIR = Path("/var/www/images").resolve()

def safe_path(filename: str) -> Path:
    target = (BASE_DIR / filename).resolve()
    if not target.is_relative_to(BASE_DIR):  # Python 3.9+
        raise ValueError("Invalid file path")
    return target
```

For `/etc/passwd`, `target` becomes `/etc/passwd`, which is outside `BASE_DIR`, so the request is rejected. The same check also catches `../` sequences.

---

## Key Takeaways

- Filtering `../` alone is not a complete defense.
- An absolute path can reference a file directly, without any traversal sequence.
- Whether it works depends on how the application builds the path.
- Resolve the path first, then confirm it is inside the allowed folder.

## References

- [PortSwigger Web Security Academy: Path traversal](https://portswigger.net/web-security/file-path-traversal)
- [SonarSource: Path Traversal Vulnerabilities in Icinga Web](https://www.sonarsource.com/blog/path-traversal-vulnerabilities-in-icinga-web/)
