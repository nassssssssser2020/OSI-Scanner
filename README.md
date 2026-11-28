# 🛡️ OSI-Scanner by Nasser
### Vulnerability Scanner - OSI 7 Layers + TCP/IP 5 Layers

Built on Android with Termux + Python. Scans any website and gives it a Security Score like SSL Labs.

---

## 🚀 What it does

| Layer | Check | Attack it Prevents |
| :--- | :--- | :--- |
| Layer 6 OSI / Application TCP/IP | HSTS Header | SSL Stripping |
| Layer 5 OSI / Application TCP/IP | Cookie Secure + HttpOnly | Session Hijacking / XSS Cookie Theft |
| Layer 7 OSI / Application TCP/IP | CSP + X-Frame-Options | XSS + Clickjacking |
| Layer 4 OSI / Transport TCP/IP | Open Ports 80, 443, 22, 21, 8080 | Open Service Exposure |

## 📊 Scoring System

- Start at 100/100
- No HSTS: -20
- No CSP: -20
- No X-Frame-Options: -15
- Session Cookie Missing Secure: -20
- Session Cookie Missing HttpOnly: -15
- Risky Port Open (21, 8080): -10

**Grades:**
- 90-100 = A+ EXCELLENT
- 70-89 = B GOOD
- 50-69 = C WEAK
- 0-49 = F DANGEROUS

## 📸 Test Results

**GitHub.com**
