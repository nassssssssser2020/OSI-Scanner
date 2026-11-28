import socket
import ssl
import urllib.request

print("=== OSI-SCANNER V1 by Nasser ===")
url = input("Enter site (example: https://example.com): ").strip()
if not url.startswith("http"):
    url = "https://" + url

domain = url.replace("https://","").replace("http://","").split("/")[0]

print(f"\n[+] Scanning: {domain} ...\n")

# --- LAYER 6: Presentation - SSL Stripping / HSTS ---
try:
    req = urllib.request.Request(url, method='HEAD')
    res = urllib.request.urlopen(req, timeout=5)
    headers = res.headers
    print("--- LAYER 6: Presentation (SSL Stripping) ---")
    hsts = headers.get("Strict-Transport-Security")
    if hsts:
        print(f"[SAFE] HSTS Found: {hsts}")
    else:
        print("[VULNERABLE] No HSTS! SSL Stripping Possible")
        print("  FIX: Add header -> Strict-Transport-Security: max-age=31536000; includeSubdomains; preload")
except Exception as e:
    print(f"[ERROR] Layer 6: {e}")

# --- LAYER 5: Session - Cookie Check ---
print("\n--- LAYER 5: Session (Session Hijacking) ---")
try:
    cookies = headers.get_all("Set-Cookie") if hasattr(headers, 'get_all') else [headers.get("Set-Cookie")]
    if not cookies or cookies[0] is None:
        print("[INFO] No cookie sent on homepage. Try a login page.")
    else:
        for c in cookies:
            print(f"Cookie: {c[:80]}...")
            if "Secure" not in c:
                print("  [VULNERABLE] Missing Secure - Cookie can go over HTTP")
            if "HttpOnly" not in c:
                print("  [VULNERABLE] Missing HttpOnly - Cookie can be stolen by XSS")
            if "Secure" in c and "HttpOnly" in c:
                print("  [SAFE] Cookie has Secure + HttpOnly")
            print("  FIX: Set-Cookie: ...; Secure; HttpOnly; SameSite=Strict")
except Exception as e:
    print(f"[ERROR] Layer 5: {e}")

# --- LAYER 7: Application - XSS Headers ---
print("\n--- LAYER 7: Application (XSS) ---")
xss = headers.get("X-XSS-Protection")
csp = headers.get("Content-Security-Policy")
xframe = headers.get("X-Frame-Options")
if csp:
    print(f"[SAFE] CSP Found: {csp[:60]}...")
else:
    print("[VULNERABLE] No Content-Security-Policy - XSS Easier")
    print("  FIX: Add header -> Content-Security-Policy: default-src 'self'")
if xframe:
    print(f"[SAFE] X-Frame-Options: {xframe}")
else:
    print("[VULNERABLE] No X-Frame-Options - Clickjacking Possible")

# --- LAYER 4: Transport - Open Ports ---
print("\n--- LAYER 4: Transport (Open Ports) ---")
for port in [80, 443, 22, 21, 8080]:
    s = socket.socket()
    s.settimeout(1)
    try:
        s.connect((domain, port))
        print(f"[OPEN] Port {port} is OPEN")
        s.close()
    except:
        print(f"[CLOSED] Port {port} is closed")

print("\n=== Scan Done! Revise & Fix ===")
