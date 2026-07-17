#!/usr/bin/env python3
"""
Advanced Recon Master v3.0 - Deep Async Asset & Endpoint Discovery
====================================================================
FOR AUTHORIZED SECURITY TESTING ONLY.

Only run this against domains you own, or for which you have explicit,
documented authorization to test (bug bounty scope, signed pentest
engagement letter, your own infra). Running active recon / enumeration
against systems you don't have permission to test is illegal in most
jurisdictions, independent of intent.

What's new vs v2:
  - Fully async engine (httpx + asyncio) instead of blocking ThreadPoolExecutor
  - Per-host concurrency limiting / politeness delay (won't hammer targets)
  - More passive subdomain sources: crt.sh, AlienVault OTX, Wayback CDX hostnames
  - Subdomain permutation engine (generates dev-api, api-v2, etc. from hits)
  - Source map (.js.map) discovery & parsing -> recovers original file trees,
    which usually exposes far more endpoints than the minified bundle alone
  - Chained JS discovery: follows JS-referenced JS (webpack chunks, dynamic
    imports) up to a bounded depth, not just JS linked from HTML
  - robots.txt / sitemap.xml / OpenAPI-Swagger spec parsing (structured,
    not just "found the file")
  - Lightweight tech fingerprinting to tailor which extra paths get probed
  - Checkpoint/resume support for long scans
  - Content hashing so re-scans can diff what's new
"""

import argparse
import asyncio
import hashlib
import json
import os
import re
import time
from collections import defaultdict
from datetime import datetime
from urllib.parse import urlparse, urljoin, parse_qs

import httpx

try:
    import dns.asyncresolver
    HAVE_DNS = True
except ImportError:
    HAVE_DNS = False


class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'


SECRET_PATTERNS = {
    'AWS Access Key': r'AKIA[0-9A-Z]{16}',
    'AWS Secret Key': r'aws_secret_access_key\s*=\s*["\']?([A-Za-z0-9/+=]{40})["\']?',
    'Google API Key': r'AIza[0-9A-Za-z\-_]{35}',
    'Google OAuth': r'[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com',
    'GitHub Token': r'gh[pousr]_[0-9a-zA-Z]{36}',
    'Slack Token': r'xox[baprs]-[0-9]{10,12}-[0-9]{10,12}-[0-9a-zA-Z]{24,32}',
    'Private Key': r'-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
    'Stripe API Key': r'sk_live_[0-9a-zA-Z]{24}',
    'Twilio API Key': r'SK[0-9a-fA-F]{32}',
    'JWT Token': r'eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*',
    'Generic Secret': r'["\']?(?:api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|secret[_-]?key)["\']?\s*[:=]\s*["\']([^"\']{20,})["\']',
    'Database URL': r'(mongodb|mysql|postgres|redis)://[^\s"\'<>]+',
    'Generic Password': r'["\']?(?:password|passwd|pwd)["\']?\s*[:=]\s*["\']([^"\']{4,})["\']',
}

DNS_WORDLIST = [
    'www', 'mail', 'ftp', 'webmail', 'smtp', 'pop', 'ns1', 'webdisk',
    'ns2', 'cpanel', 'whm', 'autodiscover', 'autoconfig', 'm', 'imap',
    'test', 'ns', 'blog', 'pop3', 'dev', 'www2', 'admin', 'forum',
    'news', 'vpn', 'ns3', 'mail2', 'new', 'mysql', 'old', 'lists',
    'support', 'mobile', 'mx', 'static', 'docs', 'beta', 'shop', 'sql',
    'secure', 'demo', 'cp', 'calendar', 'wiki', 'web', 'media', 'email',
    'images', 'img', 'www1', 'intranet', 'portal', 'video', 'sip', 'dns2',
    'api', 'cdn', 'stats', 'dns1', 'ns4', 'www3', 'dns', 'search',
    'staging', 'server', 'mx1', 'chat', 'wap', 'my', 'svn', 'mail1',
    'sites', 'proxy', 'ads', 'host', 'crm', 'cms', 'backup', 'mx2',
    'dev1', 'dev2', 'uat', 'stage', 'prod', 'production', 'internal',
    'public', 'private', 'gateway', 'sandbox', 'test1', 'test2',
    'api-dev', 'api-staging', 'api-prod', 'graphql', 'rest', 'websocket',
    'app', 'apps', 'dashboard', 'user', 'admin-panel', 'panel',
]

PERMUTATION_PREFIXES = ['dev', 'staging', 'uat', 'test', 'v2', 'internal', 'beta', 'old', 'new', 'api']
PERMUTATION_SUFFIXES = ['dev', 'staging', 'uat', 'test', 'v2', 'internal', 'old', 'new']

ENDPOINT_WORDLIST = [
    '/api/v1/users', '/api/v1/login', '/api/v1/auth', '/api/v1/admin',
    '/api/v2/users', '/api/v2/login', '/api/v2/auth',
    '/api/users', '/api/login', '/api/register', '/api/token',
    '/api/user', '/api/me', '/api/profile', '/api/settings',
    '/api/config', '/api/status', '/api/health', '/api/version',
    '/graphql', '/graphiql', '/graphql/console', '/api/graphql',
    '/rest/v1/', '/rest/v2/', '/rest/api',
    '/admin', '/admin/', '/admin/login', '/admin/dashboard',
    '/administrator', '/wp-admin', '/cpanel', '/phpmyadmin',
    '/adminer', '/admin-panel', '/control-panel', '/management',
    '/login', '/signin', '/signup', '/register', '/logout',
    '/auth', '/auth/login', '/auth/register', '/authenticate',
    '/oauth', '/oauth/callback', '/oauth2/callback', '/sso', '/saml', '/saml2',
    '/upload', '/uploads', '/download', '/downloads', '/files', '/file',
    '/assets', '/media', '/config', '/config.json', '/config.php',
    '/configuration', '/settings', '/settings.json', '/app.config',
    '/debug', '/console', '/trace', '/phpinfo.php', '/info.php', '/test.php',
    '/server-status', '/docs', '/documentation', '/swagger', '/swagger-ui',
    '/swagger.json', '/swagger/v1/swagger.json', '/api-docs', '/redoc',
    '/openapi.json', '/v2/api-docs', '/v3/api-docs',
    '/ws', '/websocket', '/socket.io', '/sockjs',
    '/mobile/api', '/app/api', '/internal', '/internal/api',
    '/private', '/private/api', '/actuator', '/actuator/health',
    '/actuator/env', '/metrics', '/.well-known/security.txt',
]

SENSITIVE_PATHS = [
    '/.git/HEAD', '/.git/config', '/.git/index', '/.gitignore',
    '/.env', '/.env.local', '/.env.production', '/.env.development',
    '/.env.backup', '/.env.old', '/.env.save',
    '/config.json', '/config.php', '/config.yaml', '/config.yml',
    '/configuration.php', '/settings.php', '/database.yml',
    '/app.config', '/web.config', '/application.properties',
    '/backup.zip', '/backup.sql', '/backup.tar.gz', '/db.sql',
    '/database.sql', '/dump.sql', '/site-backup.zip',
    '/.aws/credentials', '/.aws/config', '/credentials',
    '/.azure/credentials', '/.dockerenv',
    '/.ssh/id_rsa', '/.ssh/id_rsa.pub', '/.ssh/authorized_keys',
    '/error.log', '/access.log', '/debug.log', '/app.log',
    '/error_log', '/errors.log', '/development.log',
    '/phpinfo.php', '/info.php', '/test.php',
    '/adminer.php', '/phpmyadmin',
    '/package.json', '/composer.json', '/package-lock.json',
    '/composer.lock', '/yarn.lock', '/Gemfile', '/Gemfile.lock',
    '/requirements.txt', '/Pipfile', '/pom.xml',
    '/README.md', '/CHANGELOG.md',
    '/server-status', '/server-info', '/.htaccess', '/.htpasswd',
    '/crossdomain.xml', '/clientaccesspolicy.xml',
    '/robots.txt', '/sitemap.xml', '/security.txt',
    '/.well-known/security.txt',
]

TECH_WORDLIST_EXTRA = {
    'wordpress': ['/wp-login.php', '/wp-json/wp/v2/users', '/wp-content/debug.log', '/xmlrpc.php'],
    'laravel': ['/.env', '/telescope', '/horizon', '/_ignition/health-check'],
    'django': ['/admin/login/?next=/admin/', '/api/schema/', '/__debug__/'],
    'spring': ['/actuator', '/actuator/env', '/actuator/heapdump', '/actuator/beans'],
    'nginx': ['/nginx_status'],
}


def sha256_short(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8', errors='ignore')).hexdigest()[:16]


class AsyncReconMaster:
    def __init__(self, domain, output_dir="advanced_recon", max_hosts=15,
                 concurrency=15, delay=0.05, js_depth=2, resume=True):
        self.domain = domain
        self.output_dir = output_dir
        self.max_hosts = max_hosts
        self.js_depth = js_depth
        self.resume = resume

        self.subdomains = set()
        self.live_hosts = set()          # (host, scheme)
        self.js_files = {}               # url -> info dict
        self.js_seen_hashes = set()
        self.endpoints = set()
        self.api_endpoints = set()
        self.parameters = defaultdict(set)
        self.secrets_found = []
        self.sensitive_files = []
        self.tech_fingerprints = {}      # host -> set of detected techs
        self.wayback_urls = set()
        self.source_map_endpoints = set()

        os.makedirs(output_dir, exist_ok=True)
        self.log_file = f"{output_dir}/{domain}_recon_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        self.checkpoint_file = f"{output_dir}/{domain}_checkpoint.json"

        self.client_sem = asyncio.Semaphore(concurrency)
        self.per_host_sem = defaultdict(lambda: asyncio.Semaphore(6))
        self.delay = delay

        self._load_checkpoint()

    # ---------------- utility ----------------

    def log(self, message, color=Colors.OKBLUE):
        timestamp = datetime.now().strftime('%H:%M:%S')
        print(f"{color}[{timestamp}] {message}{Colors.ENDC}")
        with open(self.log_file, 'a') as f:
            f.write(f"[{timestamp}] {message}\n")

    def _load_checkpoint(self):
        if self.resume and os.path.exists(self.checkpoint_file):
            try:
                with open(self.checkpoint_file) as f:
                    data = json.load(f)
                self.subdomains = set(data.get('subdomains', []))
                self.live_hosts = set(tuple(x) for x in data.get('live_hosts', []))
                self.endpoints = set(data.get('endpoints', []))
                self.api_endpoints = set(data.get('api_endpoints', []))
                print(f"[resume] Loaded checkpoint: {len(self.subdomains)} subdomains, "
                      f"{len(self.live_hosts)} live hosts")
            except Exception:
                pass

    def _save_checkpoint(self):
        data = {
            'subdomains': list(self.subdomains),
            'live_hosts': [list(x) for x in self.live_hosts],
            'endpoints': list(self.endpoints),
            'api_endpoints': list(self.api_endpoints),
        }
        with open(self.checkpoint_file, 'w') as f:
            json.dump(data, f)

    async def _get(self, client, url, **kw):
        """Rate-limited, per-host-limited GET that never raises."""
        host = urlparse(url).netloc
        async with self.client_sem, self.per_host_sem[host]:
            try:
                await asyncio.sleep(self.delay)
                resp = await client.get(url, timeout=10, **kw)
                return resp
            except Exception:
                return None

    # ---------------- phase 1: subdomain enumeration ----------------

    async def enumerate_subdomains_crtsh(self, client):
        self.log("[+] crt.sh (certificate transparency)...", Colors.OKCYAN)
        try:
            url = f"https://crt.sh/?q=%.{self.domain}&output=json"
            resp = await client.get(url, timeout=30)
            if resp and resp.status_code == 200:
                for entry in resp.json():
                    for sub in entry.get('name_value', '').split('\n'):
                        sub = sub.strip().lower()
                        if sub.endswith(self.domain) and '*' not in sub:
                            self.subdomains.add(sub)
            self.log(f"    crt.sh total so far: {len(self.subdomains)}", Colors.OKGREEN)
        except Exception as e:
            self.log(f"    crt.sh error: {e}", Colors.WARNING)

    async def enumerate_subdomains_otx(self, client):
        self.log("[+] AlienVault OTX passive DNS...", Colors.OKCYAN)
        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{self.domain}/passive_dns"
            resp = await client.get(url, timeout=30)
            if resp and resp.status_code == 200:
                data = resp.json()
                for rec in data.get('passive_dns', []):
                    host = rec.get('hostname', '').strip().lower()
                    if host and host.endswith(self.domain):
                        self.subdomains.add(host)
            self.log(f"    OTX total so far: {len(self.subdomains)}", Colors.OKGREEN)
        except Exception as e:
            self.log(f"    OTX error: {e}", Colors.WARNING)

    async def enumerate_subdomains_wayback(self, client):
        self.log("[+] Wayback CDX hostnames...", Colors.OKCYAN)
        try:
            url = (f"http://web.archive.org/cdx/search/cdx?url=*.{self.domain}"
                   f"/*&output=json&collapse=urlkey&fl=original")
            resp = await client.get(url, timeout=60)
            if resp and resp.status_code == 200:
                data = resp.json()
                for item in data[1:]:
                    wb_url = item[0]
                    self.wayback_urls.add(wb_url)
                    try:
                        parsed = urlparse(wb_url)
                        host = parsed.netloc.lower()
                        if host.endswith(self.domain):
                            self.subdomains.add(host)
                        if parsed.path and parsed.path != '/':
                            self.endpoints.add(parsed.path)
                        if parsed.query:
                            for p in parse_qs(parsed.query):
                                self.parameters[parsed.path].add(p)
                    except Exception:
                        continue
            self.log(f"    Wayback URLs: {len(self.wayback_urls)}, hostnames merged in", Colors.OKGREEN)
        except Exception as e:
            self.log(f"    Wayback error: {e}", Colors.WARNING)

    async def _dns_resolve(self, name):
        if not HAVE_DNS:
            return False
        try:
            resolver = dns.asyncresolver.Resolver()
            resolver.timeout = 3
            resolver.lifetime = 3
            await resolver.resolve(name, 'A')
            return True
        except Exception:
            return False

    async def enumerate_subdomains_dns(self):
        self.log(f"[+] DNS bruteforce ({len(DNS_WORDLIST)} words)...", Colors.OKCYAN)
        if not HAVE_DNS:
            self.log("    dnspython not available, skipping", Colors.WARNING)
            return
        sem = asyncio.Semaphore(60)

        async def check(sub):
            name = f"{sub}.{self.domain}"
            async with sem:
                if await self._dns_resolve(name):
                    self.subdomains.add(name)
                    self.log(f"    resolved: {name}", Colors.OKGREEN)

        await asyncio.gather(*[check(s) for s in DNS_WORDLIST])

    async def enumerate_subdomains_permutations(self):
        """Generate + resolve permutations based on already-found subdomains."""
        if not HAVE_DNS or not self.subdomains:
            return
        self.log("[+] Subdomain permutation engine...", Colors.OKCYAN)
        base_labels = set()
        for s in self.subdomains:
            label = s[: -len(self.domain)].strip('.').split('.')[0]
            if label:
                base_labels.add(label)

        candidates = set()
        for label in base_labels:
            for pre in PERMUTATION_PREFIXES:
                candidates.add(f"{pre}-{label}.{self.domain}")
                candidates.add(f"{pre}.{label}.{self.domain}")
            for suf in PERMUTATION_SUFFIXES:
                candidates.add(f"{label}-{suf}.{self.domain}")

        candidates -= self.subdomains
        candidates = list(candidates)[:400]  # cap explosion
        self.log(f"    Testing {len(candidates)} generated permutations", Colors.OKCYAN)

        sem = asyncio.Semaphore(60)

        async def check(name):
            async with sem:
                if await self._dns_resolve(name):
                    self.subdomains.add(name)
                    self.log(f"    permutation hit: {name}", Colors.OKGREEN)

        await asyncio.gather(*[check(c) for c in candidates])

    # ---------------- phase 2: live host detection ----------------

    async def check_live_hosts(self, client):
        self.log(f"[+] Checking {len(self.subdomains)} subdomains for liveness...", Colors.OKCYAN)
        sem = asyncio.Semaphore(40)

        async def probe(sub):
            async with sem:
                for scheme in ('https', 'http'):
                    try:
                        resp = await client.get(f"{scheme}://{sub}", timeout=6, follow_redirects=True)
                        if resp.status_code < 500:
                            self.live_hosts.add((sub, scheme))
                            self.log(f"    LIVE: {scheme}://{sub} [{resp.status_code}]", Colors.OKGREEN)
                            await self._fingerprint(sub, scheme, resp)
                            return
                    except Exception:
                        continue

        await asyncio.gather(*[probe(s) for s in self.subdomains])
        self._save_checkpoint()

    async def _fingerprint(self, host, scheme, resp):
        techs = set()
        headers_blob = ' '.join(f"{k}:{v}" for k, v in resp.headers.items()).lower()
        body = resp.text[:20000].lower() if resp.text else ''

        checks = {
            'wordpress': ['wp-content', 'wp-includes', 'x-powered-by: wordpress'],
            'laravel': ['laravel_session', 'x-powered-by: php'],
            'django': ['csrftoken', 'django'],
            'spring': ['x-application-context', 'jsessionid'],
            'nginx': ['server: nginx'],
            'react': ['__next_data__', 'react-root', 'data-reactroot'],
            'angular': ['ng-version'],
            'vue': ['data-v-', '__vue__'],
        }
        for tech, markers in checks.items():
            if any(m in headers_blob or m in body for m in markers):
                techs.add(tech)
        if techs:
            self.tech_fingerprints[host] = techs
            self.log(f"      tech({host}): {', '.join(sorted(techs))}", Colors.WARNING)

    # ---------------- phase 3: JS discovery + source maps ----------------

    async def discover_js_files(self, client):
        self.log("[+] JavaScript discovery + chained/source-map analysis...", Colors.OKCYAN)
        hosts = list(self.live_hosts)[:self.max_hosts]
        tasks = [self._discover_js_for_host(client, host, scheme) for host, scheme in hosts]
        await asyncio.gather(*tasks)

    async def _discover_js_for_host(self, client, host, scheme):
        base_url = f"{scheme}://{host}"
        resp = await self._get(client, base_url)
        if not resp:
            return
        html = resp.text or ''
        js_urls = set()
        for m in re.findall(r'(?:src|href)=["\']([^"\']*\.js(?:\?[^"\']*)?)["\']', html, re.I):
            js_urls.add(urljoin(base_url, m))

        common_js_paths = ['/assets/js/', '/static/js/', '/js/', '/scripts/',
                            '/dist/js/', '/build/js/', '/app.js', '/main.js',
                            '/bundle.js', '/vendor.js', '/app.min.js', '/main.min.js']
        for p in common_js_paths:
            js_urls.add(urljoin(base_url, p))

        queue = [(u, 0) for u in js_urls]
        visited = set()

        while queue:
            url, depth = queue.pop()
            if url in visited or depth > self.js_depth:
                continue
            visited.add(url)
            chained = await self._analyze_js_file(client, url)
            if chained and depth < self.js_depth:
                for c in chained:
                    if c not in visited:
                        queue.append((c, depth + 1))

    async def _analyze_js_file(self, client, js_url):
        """Fetch + analyze one JS file. Returns set of chained JS urls found inside."""
        resp = await self._get(client, js_url)
        if not resp or resp.status_code != 200 or not resp.text:
            return set()

        content = resp.text
        content_hash = sha256_short(content)
        if content_hash in self.js_seen_hashes:
            return set()
        self.js_seen_hashes.add(content_hash)

        info = {
            'url': js_url, 'size': len(content), 'hash': content_hash,
            'endpoints': [], 'api_calls': [], 'secrets': [], 'source_map': None,
        }

        api_patterns = [
            r'["\']/(api|rest|graphql|v\d+)/[^"\']*["\']',
            r'https?://[^"\']+/api/[^"\']*',
            r'baseURL\s*[:=]\s*["\']([^"\']+)["\']',
            r'apiUrl\s*[:=]\s*["\']([^"\']+)["\']',
            r'endpoint\s*[:=]\s*["\']([^"\']+)["\']',
        ]
        for pat in api_patterns:
            for match in re.findall(pat, content, re.I):
                endpoint = (match if isinstance(match, str) else match[0]).strip('"\'')
                info['api_calls'].append(endpoint)
                self.api_endpoints.add(endpoint)

        for match in re.findall(r'["\']([/][a-zA-Z0-9_\-/.{}:]+)["\']', content):
            if len(match) > 3 and '.' not in match.split('/')[-1]:
                info['endpoints'].append(match)
                self.endpoints.add(match)

        for secret_name, pattern in SECRET_PATTERNS.items():
            for match in re.findall(pattern, content, re.I | re.M):
                val = match if isinstance(match, str) else (match[0] if match else '')
                if val and len(val) > 10:
                    info['secrets'].append({'type': secret_name, 'value': val[:60]})
                    self.secrets_found.append({'type': secret_name, 'location': js_url, 'value': val[:150]})
                    self.log(f"    SECRET: {secret_name} in {js_url}", Colors.FAIL)

        # chained JS: webpack chunk refs, dynamic import(), require()
        chained = set()
        for m in re.findall(r'(?:import\(|require\()["\']([^"\']+\.js)["\']', content):
            chained.add(urljoin(js_url, m))
        for m in re.findall(r'["\']([a-zA-Z0-9_\-./]+\.chunk\.js)["\']', content):
            chained.add(urljoin(js_url, m))
        for m in re.findall(r'webpackJsonp\w*\.push.*?["\']([a-zA-Z0-9_\-./]+\.js)["\']', content):
            chained.add(urljoin(js_url, m))

        # source map: explicit //# sourceMappingURL=, else try url + .map
        map_url = None
        sm = re.search(r'//[#@]\s*sourceMappingURL=([^\s]+)', content)
        if sm:
            map_url = urljoin(js_url, sm.group(1))
        else:
            map_url = js_url + '.map'

        map_endpoints = await self._analyze_source_map(client, map_url)
        if map_endpoints:
            info['source_map'] = map_url
            self.source_map_endpoints.update(map_endpoints)
            self.endpoints.update(map_endpoints)

        self.js_files[js_url] = info
        if info['secrets']:
            self.log(f"      -> {len(info['secrets'])} secret(s) in {js_url}", Colors.FAIL)
        elif info['api_calls']:
            self.log(f"      -> {len(info['api_calls'])} api call(s) in {js_url}", Colors.WARNING)
        return chained

    async def _analyze_source_map(self, client, map_url):
        """Parse a .js.map file to recover original source file paths - these
        reveal application structure far beyond what's visible in the bundle."""
        resp = await self._get(client, map_url)
        if not resp or resp.status_code != 200 or not resp.text:
            return set()
        try:
            data = json.loads(resp.text)
        except Exception:
            return set()

        self.log(f"    SOURCE MAP FOUND: {map_url}", Colors.FAIL)
        found = set()
        for src in data.get('sources', []):
            src = src.replace('webpack://', '').lstrip('.').lstrip('/')
            if src and not src.startswith('node_modules'):
                found.add('/' + src)
        self.log(f"      -> recovered {len(found)} original source paths", Colors.WARNING)
        return found

    # ---------------- phase 4: structured file parsing ----------------

    async def parse_structured_files(self, client):
        self.log("[+] Parsing robots.txt / sitemap.xml / OpenAPI specs...", Colors.OKCYAN)
        for host, scheme in list(self.live_hosts)[:self.max_hosts]:
            base = f"{scheme}://{host}"
            await self._parse_robots(client, base)
            await self._parse_sitemap(client, base)
            await self._parse_openapi(client, base)

    async def _parse_robots(self, client, base):
        resp = await self._get(client, urljoin(base, '/robots.txt'))
        if resp and resp.status_code == 200 and resp.text:
            for line in resp.text.splitlines():
                m = re.match(r'(?i)(disallow|allow):\s*(\S+)', line.strip())
                if m:
                    self.endpoints.add(m.group(2))

    async def _parse_sitemap(self, client, base):
        resp = await self._get(client, urljoin(base, '/sitemap.xml'))
        if resp and resp.status_code == 200 and resp.text:
            for loc in re.findall(r'<loc>([^<]+)</loc>', resp.text):
                try:
                    path = urlparse(loc).path
                    if path:
                        self.endpoints.add(path)
                except Exception:
                    continue

    async def _parse_openapi(self, client, base):
        for path in ['/openapi.json', '/swagger.json', '/v2/api-docs',
                      '/v3/api-docs', '/swagger/v1/swagger.json']:
            resp = await self._get(client, urljoin(base, path))
            if resp and resp.status_code == 200 and resp.text:
                try:
                    spec = json.loads(resp.text)
                except Exception:
                    continue
                paths = spec.get('paths', {})
                for p in paths:
                    self.endpoints.add(p)
                    self.api_endpoints.add(p)
                self.log(f"    OPENAPI SPEC: {base}{path} -> {len(paths)} documented endpoints", Colors.FAIL)

    # ---------------- phase 5: endpoint + sensitive-file probing ----------------

    async def discover_endpoints(self, client):
        self.log("[+] Probing endpoint wordlist...", Colors.OKCYAN)
        for host, scheme in list(self.live_hosts)[:self.max_hosts]:
            base = f"{scheme}://{host}"
            wordlist = list(ENDPOINT_WORDLIST)
            for tech in self.tech_fingerprints.get(host, []):
                wordlist.extend(TECH_WORDLIST_EXTRA.get(tech, []))

            async def check(ep, base=base):
                resp = await self._get(client, urljoin(base, ep), follow_redirects=False)
                if resp and resp.status_code in (200, 201, 301, 302, 401, 403):
                    self.endpoints.add(ep)
                    self.log(f"    ENDPOINT: {base}{ep} [{resp.status_code}]", Colors.OKGREEN)

            await asyncio.gather(*[check(ep) for ep in wordlist])

    async def discover_sensitive_files(self, client):
        self.log("[+] Scanning for sensitive files...", Colors.OKCYAN)
        for host, scheme in list(self.live_hosts)[:self.max_hosts]:
            base = f"{scheme}://{host}"

            async def check(path, base=base):
                resp = await self._get(client, urljoin(base, path), follow_redirects=False)
                if resp and resp.status_code == 200:
                    severity = 'HIGH' if any(x in path for x in
                                              ['.git', '.env', 'backup', '.aws', '.ssh', '.sql']) else 'MEDIUM'
                    info = {'url': f"{base}{path}", 'path': path,
                            'size': len(resp.content), 'severity': severity}
                    self.sensitive_files.append(info)
                    self.log(f"    SENSITIVE: {info['url']} [{severity}]", Colors.FAIL)

            await asyncio.gather(*[check(p) for p in SENSITIVE_PATHS])

    # ---------------- reporting ----------------

    def discover_parameters(self):
        self.log("[+] Parameter categorization...", Colors.OKCYAN)
        common = ['id', 'user', 'username', 'email', 'page', 'lang', 'search', 'q',
                  'query', 'filter', 'sort', 'category', 'type', 'format', 'callback',
                  'redirect', 'url', 'path', 'file', 'debug', 'admin', 'token', 'key']
        all_params = set(common)
        for s in self.parameters.values():
            all_params.update(s)

        categories = {'sensitive': [], 'injection_points': [], 'common': []}
        for p in all_params:
            pl = p.lower()
            if any(x in pl for x in ['key', 'token', 'secret', 'password', 'auth']):
                categories['sensitive'].append(p)
            elif any(x in pl for x in ['id', 'file', 'url', 'path', 'redirect', 'callback']):
                categories['injection_points'].append(p)
            else:
                categories['common'].append(p)
        for cat, params in categories.items():
            if params:
                self.log(f"    {cat}: {len(params)}", Colors.WARNING)
        return all_params, categories

    def generate_report(self):
        self.log("[+] Generating reports...", Colors.OKCYAN)
        all_params, param_categories = self.discover_parameters()

        report = {
            'domain': self.domain,
            'timestamp': datetime.now().isoformat(),
            'summary': {
                'subdomains': len(self.subdomains),
                'live_hosts': len(self.live_hosts),
                'js_files': len(self.js_files),
                'endpoints': len(self.endpoints),
                'api_endpoints': len(self.api_endpoints),
                'secrets_found': len(self.secrets_found),
                'sensitive_files': len(self.sensitive_files),
                'wayback_urls': len(self.wayback_urls),
                'source_map_recovered_paths': len(self.source_map_endpoints),
            },
            'subdomains': sorted(self.subdomains),
            'live_hosts': [f"{s}://{h}" for h, s in self.live_hosts],
            'tech_fingerprints': {k: list(v) for k, v in self.tech_fingerprints.items()},
            'js_files': list(self.js_files.values()),
            'endpoints': sorted(self.endpoints),
            'api_endpoints': sorted(self.api_endpoints),
            'source_map_recovered_paths': sorted(self.source_map_endpoints),
            'parameters': {k: list(v) for k, v in self.parameters.items()},
            'parameter_categories': param_categories,
            'secrets': self.secrets_found,
            'sensitive_files': self.sensitive_files,
        }

        json_file = f"{self.output_dir}/{self.domain}_full_report.json"
        with open(json_file, 'w') as f:
            json.dump(report, f, indent=2)

        with open(f"{self.output_dir}/{self.domain}_endpoints.txt", 'w') as f:
            f.write('\n'.join(sorted(self.endpoints)))

        with open(f"{self.output_dir}/{self.domain}_api_endpoints.txt", 'w') as f:
            f.write('\n'.join(sorted(self.api_endpoints)))

        with open(f"{self.output_dir}/{self.domain}_source_map_paths.txt", 'w') as f:
            f.write('\n'.join(sorted(self.source_map_endpoints)))

        if self.secrets_found:
            with open(f"{self.output_dir}/{self.domain}_SECRETS_FOUND.txt", 'w') as f:
                f.write("CRITICAL: SECRETS FOUND\n" + "=" * 80 + "\n\n")
                for s in self.secrets_found:
                    f.write(f"Type: {s['type']}\nLocation: {s['location']}\nValue: {s['value']}\n")
                    f.write("-" * 80 + "\n")

        summary_file = f"{self.output_dir}/{self.domain}_SUMMARY.txt"
        with open(summary_file, 'w') as f:
            f.write(f"RECON REPORT - {self.domain}\n")
            f.write(f"Generated: {datetime.now()}\n\n")
            for k, v in report['summary'].items():
                f.write(f"{k}: {v}\n")

        self.log(f"\nSubdomains: {len(self.subdomains)} | Live: {len(self.live_hosts)} | "
                  f"JS: {len(self.js_files)} | Endpoints: {len(self.endpoints)} | "
                  f"Source-map paths: {len(self.source_map_endpoints)} | "
                  f"Secrets: {len(self.secrets_found)} | Sensitive files: {len(self.sensitive_files)}",
                  Colors.OKGREEN)
        self.log(f"Reports written to {self.output_dir}/", Colors.OKCYAN)
        if os.path.exists(self.checkpoint_file):
            os.remove(self.checkpoint_file)

    # ---------------- orchestration ----------------

    async def run(self):
        self.log("=" * 70, Colors.HEADER)
        self.log(f"ADVANCED RECON MASTER v3.0 (async) - Target: {self.domain}", Colors.HEADER)
        self.log("=" * 70, Colors.HEADER)
        start = time.time()

        limits = httpx.Limits(max_connections=100, max_keepalive_connections=20)
        headers = {'User-Agent': 'AdvancedReconMaster/3.0 (authorized-security-testing)'}
        async with httpx.AsyncClient(verify=False, limits=limits, headers=headers) as client:

            self.log("PHASE 1: Subdomain enumeration (passive + DNS + permutations)", Colors.HEADER)
            await asyncio.gather(
                self.enumerate_subdomains_crtsh(client),
                self.enumerate_subdomains_otx(client),
                self.enumerate_subdomains_wayback(client),
            )
            await self.enumerate_subdomains_dns()
            await self.enumerate_subdomains_permutations()
            self._save_checkpoint()

            self.log("PHASE 2: Live host detection + tech fingerprinting", Colors.HEADER)
            if self.subdomains:
                await self.check_live_hosts(client)

            self.log("PHASE 3: JavaScript discovery, chained JS, source maps", Colors.HEADER)
            if self.live_hosts:
                await self.discover_js_files(client)

            self.log("PHASE 4: robots.txt / sitemap.xml / OpenAPI specs", Colors.HEADER)
            if self.live_hosts:
                await self.parse_structured_files(client)

            self.log("PHASE 5: Endpoint wordlist probing (tech-aware)", Colors.HEADER)
            if self.live_hosts:
                await self.discover_endpoints(client)

            self.log("PHASE 6: Sensitive file scanning", Colors.HEADER)
            if self.live_hosts:
                await self.discover_sensitive_files(client)

        self.log("PHASE 7: Reporting", Colors.HEADER)
        self.generate_report()

        self.log(f"Total time: {time.time() - start:.1f}s", Colors.OKCYAN)


def main():
    import warnings
    warnings.filterwarnings("ignore")

    parser = argparse.ArgumentParser(
        description='Advanced Recon Master v3.0 - authorized security testing only',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python3 advanced_recon_v3.py -d example.com
  python3 advanced_recon_v3.py -d example.com -o results --concurrency 20 --no-resume

By using this tool you confirm you own the target domain or have explicit
written authorization to test it.
        '''
    )
    parser.add_argument('-d', '--domain', required=True, help='Target domain')
    parser.add_argument('-o', '--output', default='advanced_recon', help='Output directory')
    parser.add_argument('--max-hosts', type=int, default=15, help='Max live hosts to deep-scan')
    parser.add_argument('--concurrency', type=int, default=15, help='Global concurrent requests')
    parser.add_argument('--delay', type=float, default=0.05, help='Delay between requests per host (s)')
    parser.add_argument('--js-depth', type=int, default=2, help='Chained JS follow depth')
    parser.add_argument('--no-resume', action='store_true', help='Ignore any existing checkpoint')
    parser.add_argument('-y', '--yes', action='store_true',
                         help='Confirm you are authorized to test this domain (skips prompt)')

    args = parser.parse_args()
    domain = args.domain.lower().strip()
    if domain.startswith('http'):
        domain = urlparse(domain).netloc

    if not args.yes:
        confirm = input(
            f"Confirm you own {domain} or have explicit written authorization to test it [y/N]: "
        ).strip().lower()
        if confirm != 'y':
            print("Aborting. Re-run with -y once you have authorization.")
            return

    print(f"{Colors.HEADER}Advanced Recon Master v3.0{Colors.ENDC} - target: "
          f"{Colors.OKGREEN}{domain}{Colors.ENDC}")

    recon = AsyncReconMaster(
        domain, args.output, max_hosts=args.max_hosts,
        concurrency=args.concurrency, delay=args.delay,
        js_depth=args.js_depth, resume=not args.no_resume,
    )
    asyncio.run(recon.run())


if __name__ == '__main__':
    main()
