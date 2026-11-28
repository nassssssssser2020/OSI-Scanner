import socket
import urllib.request
import datetime

print("=== OSI-SCANNER V2 by Nasser | OSI 7 + TCP/IP 5 ===")
url = input("Enter site (example: https://github.com): ").strip()
if not url.startswith("http"):
    url = "https://" + url

domain = url.replace("https://","").replace("http://","").split("/")[0]
report = []
report.append(f"Scan Report for {domain} - {datetime.datetime.now()}")
report.append("="*50)

print(f"\n[+] Scanning: {domain} ...\n")

try:
    req = urllib.request.Request(url, method='HEAD', headers={'User-Agent':'Mozilla/5.0'})
    res = urllib.request.urlopen(req, timeout=7)
    headers = res.headers
    all_cookies = headers.get_all("Set-Cookie") or []
except Exception as e:
    print(f"[ERROR] Cannot connect: {e}")
    exit()

# --- LAYER 6 OSI = APPLICATION TCP/IP ---
print("--- LAYER 6 OSI / APPLICATION TCP/IP : SSL Stripping ---")
hsts = headers.get("Strict-Transport-Security")
if hsts:
    msg = f"[SAFE] HSTS Found: {hsts}"
else:
    msg = "[VULNERABLE] No HSTS! SSL Stripping Possible | FIX: Strict-Transport-Security: max-age=31536000; includeSubdomains; preload"
print(msg); report.append(msg)

# --- LAYER 5 OSI = APPLICATION TCP/IP ---
print("\n--- LAYER 5 OSI / APPLICATION TCP/IP : Session Hijacking ---")
if not all_cookies:
    msg = "[INFO] No cookie on homepage. Try login page."
    print(msg); report.append(msg)
else:
    for c in all_cookies:
        # Get cookie name
        name = c.split("=")[0].strip()
        low = c.lower()
        is_session = any(x in name.lower() for x in ["sess","session","token","auth","sid","id"])
        tag = "CRITICAL-SESSION" if is_session else "INFO-TRACKING"
        print(f"\nCookie [{tag}]: {name}")
        report.append(f"Cookie [{tag}]: {name}")
        # Check FULL cookie, case-insensitive - this fixes V1 bug
        if "secure" not in low:
            if is_session:
                msg = f"  [VULNERABLE] {name} Missing Secure - Session can be stolen!"
            else:
                msg = f"  [LOW] {name} Missing Secure - OK, not a session cookie"
            print(msg); report.append(msg)
        else:
            msg = f"  [SAFE] {name} has Secure"
            print(msg); report.append(msg)
        if "httponly" not in low:
            if is_session:
                msg = f"  [VULNERABLE] {name} Missing HttpOnly - XSS can steal it!"
            else:
                msg = f"  [LOW] {name} Missing HttpOnly - OK, not a session cookie"
            print(msg); report.append(msg)
        else:
            msg = f"  [SAFE] {name} has HttpOnly"
            print(msg); report.append(msg)

# --- LAYER 7 OSI = APPLICATION TCP/IP ---
print("\n--- LAYER 7 OSI / APPLICATION TCP/IP : XSS / Clickjacking ---")
csp = headers.get("Content-Security-Policy")
if csp:
    msg = f"[SAFE] CSP Found"
else:
    msg = "[VULNERABLE] No CSP - XSS Easier | FIX: Content-Security-Policy: default-src 'self'"
print(msg); report.append(msg)
xframe = headers.get("X-Frame-Options")
if xframe:
    msg = f"[SAFE] X-Frame-Options: {xframe}"
else:
    msg = "[VULNERABLE] No X-Frame-Options - Clickjacking Possible"
print(msg); report.append(msg)

# --- LAYER 4 OSI = TRANSPORT TCP/IP ---
print("\n--- LAYER 4 OSI / TRANSPORT TCP/IP : Open Ports ---")
for port in [80, 443, 22, 21, 8080]:
    s = socket.socket()
    s.settimeout(1)
    try:
        s.connect((domain, port))
        msg = f"[OPEN] Port {port} is OPEN"
        s.close()
    except:
        msg = f"[CLOSED] Port {port} is closed"
    print(msg); report.append(msg)

# Save report
with open("report.txt","w") as f:
    f.write("\n".join(report))
print("\n[+] Report saved to report.txt")
print("=== V2 Scan Done! ===")
