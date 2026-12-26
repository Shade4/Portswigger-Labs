# Path Traversal (Directory Traversal)

## What is Path Traversal?

**Path traversal**, also known as **directory traversal**, is a web vulnerability that lets an attacker access files outside the folder the application intended to use.

It happens when an application builds a file path from user input without properly validating it. By manipulating that input, the attacker moves around the server's directory structure and reads files that were never meant to be exposed.

The result depends on what the server process is allowed to access. An attacker might read:

- **Source code and application data**, which can reveal further vulnerabilities.
- **Credentials**, such as database passwords or API keys for back-end systems.
- **Sensitive operating system files**, which describe users and configuration.

If the flaw also allows **writing** files, an attacker could alter data or application behavior, and may end up taking full control of the server.

---

## A Simple Analogy

Imagine asking a librarian:

> "Can I have the book *Harry Potter* from the Fantasy section?"

The librarian retrieves:

```text
Library/
└── Fantasy/
    └── HarryPotter.pdf
```

Now imagine a librarian who follows every instruction without checking whether you are allowed into that area. You say:

> "Go back one room... then another... then another... now bring me the manager's confidential salary records."

The path becomes:

```text
../../../Manager/SalaryRecords.pdf
```

Instead of a fantasy book, you walk away with confidential documents. A path traversal attack works the same way.

---

## Technical Example

An online shop loads product images like this:

```html
<img src="/loadImage?filename=218.png">
```

The server keeps images in `/var/www/images/` and appends the `filename` value to it:

```text
/var/www/images/218.png
```

If the value is not validated, an attacker can request:

```text
https://insecure-website.com/loadImage?filename=../../../etc/passwd
```

The server then tries to read:

```text
/var/www/images/../../../etc/passwd
```

which resolves to:

```text
/etc/passwd
```

---

## Understanding `../`

`../` means **move one directory up**.

| Step | Current location |
|---|---|
| Start | `/var/www/images/` |
| First `../` | `/var/www/` |
| Second `../` | `/var/` |
| Third `../` | `/` (filesystem root) |

So `../../../etc/passwd` climbs back to the root and then goes into the `etc` directory.

On Windows, both `../` and `..\` work:

```text
https://insecure-website.com/loadImage?filename=..\..\..\windows\win.ini
```

---

## Parameters That May Be Vulnerable

The lab uses `filename`, but almost any parameter can end up referencing a file.

| Category | Common names |
|---|---|
| Files and paths | `file`, `filename`, `path`, `filepath`, `dir`, `directory`, `folder`, `resource` |
| Pages and templates | `page`, `template`, `include`, `module`, `view`, `theme` |
| Documents and downloads | `document`, `download`, `attachment`, `report`, `export`, `backup`, `log` |
| Media and assets | `image`, `img`, `avatar`, `icon`, `logo`, `media`, `asset`, `content` |
| Code and configuration | `css`, `style`, `js`, `script`, `source`, `config`, `settings` |
| Custom names | `profilePic`, `resume`, `invoice`, `manual`, `thumbnail`, `cover`, `dataFile`, `xml`, `csv`, `pdf` |

Sometimes the name does not suggest a file at all:

```http
GET /api/get?id=42
```

Internally, this might load `/var/data/files/42.json`. If the application accepts values other than plain numbers here, `id` could be open to traversal too.

---

## Real-World Example: Apache HTTP Server (CVE-2021-41773)

In October 2021, a path traversal flaw was found in **Apache HTTP Server 2.4.49**, and it was exploited in real attacks.

- **Cause:** A change to URL path normalization missed some encoded forms of `..`. For example, `.%2e` (where `%2e` is an encoded dot) slipped past the check and was later treated as `..`.
- **Impact:** Attackers could read files outside the folders Apache was meant to serve, if configuration did not deny access to them. Where CGI scripts were enabled, it could also lead to remote code execution.
- **Fix:** The fix in 2.4.50 was incomplete (**CVE-2021-42013**). Version 2.4.51 closed the gap.

**Lesson:** Blocking the literal string `../` is not enough. Input must be fully decoded and resolved *before* it is checked.

---

## Lab: File Path Traversal, Simple Case

### Lab Objective

Exploit a file path traversal vulnerability and retrieve the contents of `/etc/passwd`.

![Lab Overview](Images/Lab%201/LabOverview.png)

### Step 1: Capture the Request

I launched **Burp Suite**, enabled **Intercept**, and clicked on one of the product images. The intercepted request looked like this:

![Captured Request](Images/Lab%201/Captured_Request.png)

To make testing easier, I sent the request to the **Repeater** tab.

### Step 2: Exploit the Vulnerability

The original request contained this parameter:

```text
filename=4.jpg
```

I changed it to:

```text
filename=../../../etc/passwd
```

and sent the request again.

### Step 3: Confirm the Result

The server responded with the contents of `/etc/passwd`, confirming that the application did not validate the supplied file path.

![Lab Response](Images/Lab%201/Response_Recieved.png)

---

## Prevention

1. **Avoid passing user input to filesystem APIs.** For example, accept an image ID and look up the filename on the server.
2. **Allowlist input** if a filename must be accepted, such as letters and numbers with a known extension.
3. **Canonicalize, then verify.** Resolve the full path and confirm it is still inside the intended directory.

```python
from pathlib import Path

BASE_DIR = Path("/var/www/images").resolve()

def safe_path(filename: str) -> Path:
    target = (BASE_DIR / filename).resolve()
    if not target.is_relative_to(BASE_DIR):  # Python 3.9+
        raise ValueError("Invalid file path")
    return target
```

4. **Limit permissions.** Run the application with access to only the files it needs.

---

## Key Takeaways

- Path traversal lets an attacker access files outside the intended directory.
- It occurs when user input builds file paths without proper validation.
- `../` moves one directory up.
- `/etc/passwd` is a common test target on Linux systems.
- Burp Suite Repeater is useful for modifying and replaying requests.
- Validate input and confine file access to approved directories.

## References

- [PortSwigger Web Security Academy: Path traversal](https://portswigger.net/web-security/file-path-traversal)
- [Apache HTTP Server 2.4 vulnerabilities](https://httpd.apache.org/security/vulnerabilities_24.html)
