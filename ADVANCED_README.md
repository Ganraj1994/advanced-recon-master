# Advanced Recon Master v2.0 🚀

**The most comprehensive reconnaissance tool for bug bounty hunters.**

Discover subdomains, JavaScript files, hidden endpoints, API routes, parameters, and exposed secrets automatically.

## 🎯 What Makes This ADVANCED?

### 1. **Deep JavaScript Analysis** 🔍
- Discovers ALL JavaScript files from live hosts
- Extracts API endpoints from JS code
- Finds hardcoded secrets (API keys, tokens, credentials)
- Extracts parameters and function names
- Analyzes comments for sensitive info
- Maps internal API structures

### 2. **Endpoint Extraction** 🛣️
- **100+ endpoint patterns** checked
- Discovers hidden admin panels
- Finds debug/test endpoints
- Maps REST API routes
- Detects GraphQL endpoints
- Discovers WebSocket connections
- Identifies upload/download endpoints

### 3. **Wayback Machine Integration** ⏮️
- Fetches historical URLs
- Extracts old endpoints (might still work!)
- Discovers deprecated APIs
- Finds old parameters
- Maps application evolution

### 4. **Secret Detection** 🔐
Automatically finds:
- AWS Access Keys & Secret Keys
- Google API Keys
- GitHub Personal Access Tokens
- Slack Tokens
- Stripe API Keys
- JWT Tokens
- Private Keys (RSA, EC, DSA)
- Database URLs (MongoDB, MySQL, PostgreSQL)
- Generic API keys and passwords

### 5. **Sensitive File Discovery** 📁
Automatically checks for:
- `.git` directories
- `.env` files (all variants)
- Backup files (`.sql`, `.zip`, `.tar.gz`)
- Config files
- AWS credentials
- SSH private keys
- Database dumps
- Log files
- Package manager files
- PHPInfo pages

### 6. **Parameter Discovery** 🔢
- Extracts parameters from JavaScript
- Finds parameters from Wayback URLs
- Tests common parameter names
- Categorizes parameters:
  - **Sensitive** (keys, tokens, passwords)
  - **Injection Points** (id, file, url, path)
  - **Common** (page, search, filter)

## 📦 Installation

```bash
# Install dependencies
pip3 install -r requirements.txt

# Make executable
chmod +x advanced_recon.py

# Run
python3 advanced_recon.py -d target.com
```

## 🚀 Usage

### Basic Scan
```bash
python3 advanced_recon.py -d example.com
```

### Custom Output Directory
```bash
python3 advanced_recon.py -d example.com -o my_recon
```

## 📊 Output Files

The tool generates **7 different report files**:

### 1. **Full JSON Report** (`domain_full_report.json`)
Complete machine-readable data including:
- All subdomains
- Live hosts
- JavaScript file analysis
- Endpoints and APIs
- Parameters
- Secrets found
- Sensitive files

### 2. **Endpoints List** (`domain_endpoints.txt`)
```
/api/v1/users
/api/v1/admin
/admin/dashboard
/graphql
/upload
```

### 3. **API Endpoints** (`domain_api_endpoints.txt`)
```
/api/v1/
/rest/api
/graphql
https://api.example.com/v2/
```

### 4. **JavaScript Files** (`domain_javascript_files.txt`)
```
https://example.com/static/js/main.js
  Size: 245678 bytes
  API Calls: 15
  Secrets: 2 ⚠️

https://example.com/bundle.js
  Size: 892341 bytes
  API Calls: 43
```

### 5. **🔥 SECRETS FOUND** (`domain_SECRETS_FOUND.txt`)
**CRITICAL FILE** - Only created if secrets are detected:
```
Type: AWS Access Key
Location: https://example.com/app.js
Value: AKIAIOSFODNN7EXAMPLE

Type: Google API Key  
Location: https://example.com/config.js
Value: AIzaSyD-xxxxxxxxxxxxxxxxxxx
```

### 6. **Parameters** (`domain_parameters.txt`)
```
id
user_id
api_key
token
callback
redirect_url
file_path
```

### 7. **Summary Report** (`domain_SUMMARY.txt`)
Human-readable overview with critical findings highlighted.

## 🎯 Example Output

```
[10:23:45] PHASE 1: SUBDOMAIN ENUMERATION
[10:23:46] [+] Enumerating subdomains via crt.sh...
[10:23:48]     Found 124 subdomains from crt.sh
[10:23:49] [+] DNS bruteforce enumeration...
[10:23:51]     Found: api.example.com
[10:23:52]     Found: dev.example.com

[10:24:15] PHASE 2: WAYBACK MACHINE ANALYSIS
[10:24:16] [+] Fetching URLs from Wayback Machine...
[10:24:45]     Found 3,847 URLs from Wayback
[10:24:45]     Extracted 892 unique endpoints

[10:25:12] PHASE 3: LIVE HOST DETECTION
[10:25:13]     LIVE: https://api.example.com [200]
[10:25:14]     LIVE: https://dev.example.com [200]

[10:26:34] PHASE 4: JAVASCRIPT FILE DISCOVERY & ANALYSIS
[10:26:35]     Found JS: https://api.example.com/static/js/main.js
[10:26:38]       → Found 23 API calls
[10:26:38]     🔥 SECRET FOUND: AWS Access Key in https://api.example.com/config.js
[10:26:39]     🔥 SECRET FOUND: Google API Key in https://dev.example.com/app.js

[10:27:45] PHASE 5: ENDPOINT DISCOVERY
[10:27:46]     ENDPOINT: https://api.example.com/api/v1/users [200]
[10:27:47]     ENDPOINT: https://api.example.com/graphql [200]
[10:27:48]     ENDPOINT: https://dev.example.com/admin [401]

[10:28:23] PHASE 6: SENSITIVE FILE SCANNING
[10:28:25]     🔥 SENSITIVE FILE: https://dev.example.com/.git/HEAD [HIGH]
[10:28:26]     🔥 SENSITIVE FILE: https://dev.example.com/.env [HIGH]
[10:28:27]     🔥 SENSITIVE FILE: https://dev.example.com/backup.sql [HIGH]

================================================================================
SCAN COMPLETE! 🎯
================================================================================
Subdomains: 156
Live Hosts: 23
JavaScript Files: 47
Endpoints: 892
API Endpoints: 34
🔥 SECRETS FOUND: 5 🔥
⚠️  Sensitive Files: 8
```

## 🔥 Critical Findings Examples

### Secrets in JavaScript
```javascript
// Found in main.js
const API_KEY = "AIzaSyD-xxxxxxxxxxxxxxxx";
const AWS_ACCESS = "AKIAIOSFODNN7EXAMPLE";
```

### Exposed Git Directory
```
https://dev.example.com/.git/HEAD
https://dev.example.com/.git/config
→ Use git-dumper to extract full repository!
```

### Backup Files
```
https://example.com/backup.sql (2.3 MB)
https://example.com/db_backup.zip (15.7 MB)
→ Download and analyze for credentials
```

### Hidden Admin Panels
```
https://example.com/admin [401 Unauthorized]
https://example.com/admin-panel [403 Forbidden]
→ Potential for brute-force or bypass
```

## 🛠️ Advanced Usage

### Chain with Other Tools

```bash
# 1. Run advanced recon
python3 advanced_recon.py -d target.com

# 2. Test all endpoints with httpx
cat advanced_recon/target.com_endpoints.txt | while read endpoint; do
    echo "https://target.com$endpoint"
done | httpx -silent -mc 200,401,403

# 3. Extract .git if found
git-dumper https://dev.target.com/.git ./extracted-repo

# 4. Test parameters for XSS/SQLi
cat advanced_recon/target.com_parameters.txt | while read param; do
    echo "Testing: $param"
done

# 5. Download JS files for offline analysis
cat advanced_recon/target.com_javascript_files.txt | grep "^http" | xargs -I {} wget {}
```

### Automation Script
```bash
#!/bin/bash

# Multi-target recon
targets=(
    "target1.com"
    "target2.com"
    "target3.com"
)

for domain in "${targets[@]}"; do
    echo "Scanning: $domain"
    python3 advanced_recon.py -d "$domain" -o "results_$domain"
    
    # Alert if secrets found
    if [ -f "results_$domain/${domain}_SECRETS_FOUND.txt" ]; then
        echo "🔥 SECRETS DETECTED in $domain!"
        # Send notification, email, Slack, etc.
    fi
done
```

## 🎓 Workflow for Bug Bounty

### Step 1: Initial Recon
```bash
python3 advanced_recon.py -d target.com -o target_recon
```

### Step 2: Review Critical Findings
1. Check `SECRETS_FOUND.txt` first (CRITICAL)
2. Review `SUMMARY.txt` for overview
3. Look at sensitive files

### Step 3: Analyze JavaScript
1. Download all JS files
2. Search for more hardcoded secrets
3. Map out API structure
4. Find client-side validation bypasses

### Step 4: Test Endpoints
1. Test all discovered endpoints
2. Check for authentication bypasses
3. Test different HTTP methods
4. Fuzz parameters

### Step 5: Deep Dive
1. Extract .git if found
2. Analyze backup files
3. Test admin panels
4. Exploit misconfigurations

## 📋 What Gets Found

### Real Bug Bounty Examples

✅ **AWS Keys in JavaScript** (Critical)
- `AKIA...` keys hardcoded
- Often have S3 bucket access
- Can lead to data breaches

✅ **Exposed .git Directories** (High)
- Full source code extraction
- Commit history with secrets
- Developer credentials

✅ **API Keys in Config Files** (High)
- Google Maps API keys
- SendGrid keys
- Stripe keys

✅ **Database Backups** (Critical)
- SQL dumps with user data
- Password hashes
- PII exposure

✅ **Hidden Admin Panels** (Medium/High)
- `/admin`, `/panel`, `/dashboard`
- Often poorly secured
- Potential privilege escalation

✅ **Old API Endpoints** (Medium)
- Deprecated but still active
- May lack security updates
- Bypass modern protections

## 🔧 Troubleshooting

### Wayback Takes Too Long
- Normal for large sites
- Can take 1-3 minutes
- Provides invaluable historical data

### No JavaScript Files Found
- Site may use external CDN
- Try individual subdomains
- Check CSP headers

### Too Many False Positives
- Review regex patterns
- Validate findings manually
- Tune detection rules

## ⚡ Performance Tips

1. **Faster Scans**: Reduce thread count if network is slow
2. **More Thorough**: Increase timeout values
3. **Better Results**: Run multiple times at different times
4. **Less Noise**: Focus on high-severity findings first

## 🎯 Pro Tips

### For Maximum Results:
1. **Run on multiple subdomains separately**
   ```bash
   python3 advanced_recon.py -d api.target.com
   python3 advanced_recon.py -d dev.target.com
   ```

2. **Check archived snapshots**
   - Old JS files may have more secrets
   - Use Wayback URLs directly

3. **Correlate findings**
   - Match endpoints with parameters
   - Test API calls found in JS
   - Validate secrets immediately

4. **Don't ignore low-hanging fruit**
   - Exposed git = easy win
   - Backup files = potential goldmine
   - Old endpoints = forgotten vulnerabilities

### Common Vulnerabilities to Test:

After running recon, test for:
- **IDOR** on discovered API endpoints
- **XSS** on parameters found
- **SQLi** on id/search parameters  
- **Path Traversal** on file parameters
- **SSRF** on url/callback parameters
- **Authentication Bypass** on admin endpoints
- **Information Disclosure** in JS comments

## ⚠️ Legal Disclaimer

**CRITICAL**: Only use on authorized targets!

- ✅ Your own domains
- ✅ Bug bounty programs (in-scope)
- ✅ Authorized penetration tests
- ❌ NEVER on unauthorized systems

Unauthorized testing is **ILLEGAL** and may result in:
- Criminal charges
- Civil lawsuits
- Permanent bans from platforms

## 🌟 Success Stories

This tool helps find:
- Hardcoded AWS credentials → **Critical**
- Exposed .git directories → **High** 
- Old API endpoints → **Medium/High**
- Database backups → **Critical**
- Admin panels → **Medium**

These are **REAL** bug bounty findings worth **$$$**!

## 📚 Learn More

### Recommended Tools to Use After:
- **nuclei** - Vulnerability scanning
- **ffuf** - Fuzzing endpoints
- **git-dumper** - Extract .git directories
- **JSParser** - Advanced JS analysis
- **Burp Suite** - Manual testing

### Resources:
- Bug bounty writeups
- OWASP Top 10
- HackerOne disclosed reports
- API security best practices

---

**Happy Hunting! 🎯🐛💰**

*Remember: With great power comes great responsibility. Use ethically!*
