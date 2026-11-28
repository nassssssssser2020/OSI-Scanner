import socket
import urllib.request
import datetime

print("=== OSI-SCANNER V3 by Nasser | OSI 7 + TCP/IP 5 + SCORE ===")
url = input("Enter site (example: https://github.com): ").strip()
if not url.startswith("http"):
    url = "https://" + url

domain = url.replace("https://","").replace("http://","").split("/")[0]
report = []
report.append(f"Scan Report for {domain} - {datetime.datetime.now()}")
score = 100

print(f"\n[+] Scanning: {domain} ...\n")

try:
    req = urllib.request.Request(url, method='HEAD', headers={'User-Agent':'Mozilla/5.0'})
    res = urllib.request.urlopen(req, timeout=7)
    headers = res.headers
    all_cookies = headers.get_all("Set-Cookie") or []
except Exception as e:
    print(f"[ERROR] Cannot connect: {e}")
    exit()

# --- LAYER 6 ---
print("--- LAYER 6 OSI / APPLICATION TCP/IP : SSL Stripping ---")
hsts = headers.get("Strict-Transport-Security")
if hsts:
    msg = f"[SAFE] HSTS Found: {hsts}"
else:
    msg = "[VULNERABLE] No HSTS! -20 points"
    score -= 20
print(msg); report.append(msg)

# --- LAYER 5 ---
print("\n--- LAYER 5 OSI / APPLICATION TCP/IP : Session Hijacking ---")
if not all_cookies:
    msg = "[INFO] No cookie on homepage."
    print(msg); report.append(msg)
else:
    for c in all_cookies:
        name = c.split("=")[0].strip()
        low = c.lower()
        is_session = any(x in name.lower() for x in ["sess","session","token","auth","sid"])
        tag = "CRITICAL-SESSION" if is_session else "INFO-TRACKING"
        print(f"\nCookie [{tag}]: {name}")
        report.append(f"Cookie [{tag}]: {name}")
        if "secure" not in low:
            if is_session:
                msg = f"  [VULNERABLE] {name} Missing Secure -20 points"
                score -= 20
            else:
                msg = f"  [LOW] {name} Missing Secure - OK, not session (-0)"
            print(msg); report.append(msg)
        else:
            msg = f"  [SAFE] {name} has Secure"
            print(msg); report.append(msg)
        if "httponly" not in low:
            if is_session:
                msg = f"  [VULNERABLE] {name} Missing HttpOnly -15 points"
                score -= 15
            else:
                msg = f"  [LOW] {name} Missing HttpOnly - OK (-0)"
            print(msg); report.append(msg)
        else:
            msg = f"  [SAFE] {name} has HttpOnly"
            print(msg); report.append(msg)

# --- LAYER 7 ---
print("\n--- LAYER 7 OSI / APPLICATION TCP/IP : XSS / Clickjacking ---")
csp = headers.get("Content-Security-Policy")
if csp:
    msg = f"[SAFE] CSP Found"
else:
    msg = "[VULNERABLE] No CSP -20 points"
    score -= 20
print(msg); report.append(msg)
xframe = headers.get("X-Frame-Options")
if xframe:
    msg = f"[SAFE] X-Frame-Options: {xframe}"
else:
    msg = "[VULNERABLE] No X-Frame-Options -15 points"
    score -= 15
print(msg); report.append(msg)

# --- LAYER 4 ---
print("\n--- LAYER 4 OSI / TRANSPORT TCP/IP : Open Ports ---")
for port in [80, 443, 22, 21, 8080]:
    s = socket.socket()
    s.settimeout(1)
    try:
        s.connect((domain, port))
        msg = f"[OPEN] Port {port} is OPEN"
        # Only dangerous ports lose points
        if port in [21, 8080]:
            msg += " -10 points (risky port)"
            score -= 10
        s.close()
    except:
        msg = f"[CLOSED] Port {port} is closed"
    print(msg); report.append(msg)

# --- FINAL SCORE ---
if score < 0: score = 0
print("\n" + "="*40)
print(f"FINAL SECURITY SCORE: {score}/100")
report.append(f"FINAL SCORE: {score}/100")
if score >= 90:
    grade = "A+ EXCELLENT - Very Secure!"
elif score >= 70:
    grade = "B GOOD - Minor issues"
elif score >= 50:
    grade = "C WEAK - Needs fixing"
else:
    grade = "F DANGEROUS - Vulnerable!"
print(f"GRADE: {grade}")
report.append(f"GRADE: {grade}")
print("="*40)

with open("report3.txt","w") as f:
    f.write("\n".join(report))
print("\n[+] Report saved to report3.txt")
print("=== V3 Scan Done! ===")
