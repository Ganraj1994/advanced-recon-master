#!/usr/bin/env python3
"""
Advanced Recon Master - Deep Asset & Endpoint Discovery
Comprehensive JS analysis, endpoint extraction, and critical file discovery
"""

import argparse
import json
import os
import re
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
from urllib.parse import urlparse, urljoin, parse_qs, urlsplit
from collections import defaultdict
import hashlib

class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

class AdvancedReconMaster:
    def __init__(self, domain, output_dir="advanced_recon"):
        self.domain = domain
        self.output_dir = output_dir
        self.subdomains = set()
        self.live_hosts = set()
        self.js_files = []
        self.endpoints = set()
        self.api_endpoints = set()
        self.parameters = defaultdict(set)
        self.secrets_found = []
        self.sensitive_files = []
        self.technologies = {}
        self.wayback_urls = set()
        
        os.makedirs(output_dir, exist_ok=True)
        self.setup_logging()
        
        # Patterns for finding secrets
        self.secret_patterns = {
            'AWS Access Key': r'AKIA[0-9A-Z]{16}',
            'AWS Secret Key': r'aws_secret_access_key\s*=\s*["\']?([A-Za-z0-9/+=]{40})["\']?',
            'Google API Key': r'AIza[0-9A-Za-z\\-_]{35}',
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
    
    def setup_logging(self):
        self.log_file = f"{self.output_dir}/{self.domain}_recon_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    
    def log(self, message, color=Colors.OKBLUE):
        timestamp = datetime.now().strftime('%H:%M:%S')
        print(f"{color}[{timestamp}] {message}{Colors.ENDC}")
        with open(self.log_file, 'a') as f:
            f.write(f"[{timestamp}] {message}\n")
    
    # ============ SUBDOMAIN ENUMERATION ============
    
    def enumerate_subdomains_crtsh(self):
        """Certificate Transparency logs"""
        self.log(f"[+] Enumerating subdomains via crt.sh...", Colors.OKCYAN)
        try:
            url = f"https://crt.sh/?q=%.{self.domain}&output=json"
            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                data = response.json()
                for entry in data:
                    name_value = entry.get('name_value', '')
                    subdomains = name_value.split('\n')
                    for subdomain in subdomains:
                        subdomain = subdomain.strip().lower()
                        if subdomain.endswith(self.domain) and '*' not in subdomain:
                            self.subdomains.add(subdomain)
                self.log(f"    Found {len(self.subdomains)} subdomains from crt.sh", Colors.OKGREEN)
        except Exception as e:
            self.log(f"    Error with crt.sh: {str(e)}", Colors.WARNING)
    
    def enumerate_subdomains_dns(self):
        """DNS bruteforce"""
        self.log(f"[+] DNS bruteforce enumeration...", Colors.OKCYAN)
        
        subdomains_wordlist = [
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
            'app', 'apps', 'dashboard', 'portal', 'user', 'admin-panel', 'panel'
        ]
        
        import dns.resolver
        
        def check_subdomain(sub):
            subdomain = f"{sub}.{self.domain}"
            try:
                dns.resolver.resolve(subdomain, 'A')
                self.subdomains.add(subdomain)
                return subdomain
            except:
                pass
            return None
        
        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = [executor.submit(check_subdomain, sub) for sub in subdomains_wordlist]
            for future in as_completed(futures):
                result = future.result()
                if result:
                    self.log(f"    Found: {result}", Colors.OKGREEN)
    
    # ============ WAYBACK MACHINE ============
    
    def fetch_wayback_urls(self):
        """Fetch historical URLs from Wayback Machine"""
        self.log(f"[+] Fetching URLs from Wayback Machine...", Colors.OKCYAN)
        try:
            url = f"http://web.archive.org/cdx/search/cdx?url=*.{self.domain}/*&output=json&collapse=urlkey&fl=original"
            response = requests.get(url, timeout=60)
            if response.status_code == 200:
                data = response.json()
                for item in data[1:]:  # Skip header
                    wayback_url = item[0]
                    self.wayback_urls.add(wayback_url)
                    
                    # Extract endpoints
                    parsed = urlparse(wayback_url)
                    path = parsed.path
                    if path and path != '/':
                        self.endpoints.add(path)
                    
                    # Extract parameters
                    if parsed.query:
                        params = parse_qs(parsed.query)
                        for param in params.keys():
                            self.parameters[parsed.path].add(param)
                
                self.log(f"    Found {len(self.wayback_urls)} URLs from Wayback", Colors.OKGREEN)
                self.log(f"    Extracted {len(self.endpoints)} unique endpoints", Colors.OKGREEN)
        except Exception as e:
            self.log(f"    Error with Wayback: {str(e)}", Colors.WARNING)
    
    # ============ LIVE HOST DETECTION ============
    
    def check_live_hosts(self):
        """Check which subdomains are live"""
        self.log(f"[+] Checking live hosts ({len(self.subdomains)} subdomains)...", Colors.OKCYAN)
        
        def is_alive(subdomain):
            try:
                for protocol in ['https', 'http']:
                    try:
                        url = f"{protocol}://{subdomain}"
                        response = requests.get(url, timeout=5, allow_redirects=True, verify=False)
                        if response.status_code < 500:
                            self.live_hosts.add(subdomain)
                            return (subdomain, protocol, response.status_code)
                    except:
                        continue
            except:
                pass
            return None
        
        with ThreadPoolExecutor(max_workers=30) as executor:
            futures = [executor.submit(is_alive, sub) for sub in self.subdomains]
            for future in as_completed(futures):
                result = future.result()
                if result:
                    subdomain, protocol, status = result
                    self.log(f"    LIVE: {protocol}://{subdomain} [{status}]", Colors.OKGREEN)
    
    # ============ JAVASCRIPT FILE DISCOVERY ============
    
    def discover_js_files(self):
        """Find and analyze JavaScript files"""
        self.log(f"[+] Discovering JavaScript files...", Colors.OKCYAN)
        
        js_patterns = [
            '/assets/js/', '/static/js/', '/js/', '/scripts/',
            '/dist/js/', '/build/js/', '/app.js', '/main.js',
            '/bundle.js', '/vendor.js', '/app.min.js', '/main.min.js',
            '/runtime.js', '/chunk.js', '/webpack.js', '/polyfills.js'
        ]
        
        for host in list(self.live_hosts)[:15]:  # Limit to 15 hosts
            for protocol in ['https', 'http']:
                base_url = f"{protocol}://{host}"
                
                # Get main page and find JS files
                try:
                    response = requests.get(base_url, timeout=10, verify=False)
                    html = response.text
                    
                    # Find JS files in HTML
                    js_regex = r'(?:src|href)=["\']([^"\']*\.js(?:\?[^"\']*)?)["\']'
                    matches = re.findall(js_regex, html, re.IGNORECASE)
                    
                    for js_path in matches:
                        js_url = urljoin(base_url, js_path)
                        if js_url not in [js['url'] for js in self.js_files]:
                            self.log(f"    Found JS: {js_url}", Colors.OKGREEN)
                            self.analyze_js_file(js_url)
                
                except Exception as e:
                    pass
                
                # Check common JS paths
                for pattern in js_patterns:
                    try:
                        url = urljoin(base_url, pattern)
                        response = requests.head(url, timeout=5, verify=False, allow_redirects=True)
                        if response.status_code == 200:
                            if url not in [js['url'] for js in self.js_files]:
                                self.log(f"    Found JS: {url}", Colors.OKGREEN)
                                self.analyze_js_file(url)
                    except:
                        pass
    
    def analyze_js_file(self, js_url):
        """Deep analysis of JavaScript file"""
        try:
            response = requests.get(js_url, timeout=15, verify=False)
            if response.status_code == 200:
                content = response.text
                
                js_info = {
                    'url': js_url,
                    'size': len(content),
                    'endpoints': [],
                    'api_calls': [],
                    'secrets': [],
                    'parameters': [],
                    'comments': []
                }
                
                # Extract API endpoints from JS
                # Look for common API patterns
                api_patterns = [
                    r'["\']/(api|rest|graphql|v\d+)/[^"\']*["\']',
                    r'https?://[^"\']+/api/[^"\']*',
                    r'baseURL\s*[:=]\s*["\']([^"\']+)["\']',
                    r'apiUrl\s*[:=]\s*["\']([^"\']+)["\']',
                    r'endpoint\s*[:=]\s*["\']([^"\']+)["\']',
                ]
                
                for pattern in api_patterns:
                    matches = re.findall(pattern, content, re.IGNORECASE)
                    for match in matches:
                        endpoint = match if isinstance(match, str) else match[0]
                        endpoint = endpoint.strip('"\'')
                        js_info['api_calls'].append(endpoint)
                        self.api_endpoints.add(endpoint)
                
                # Extract all endpoints (any URL-like string)
                url_pattern = r'["\']([/][a-zA-Z0-9_\-/.{}:]+)["\']'
                url_matches = re.findall(url_pattern, content)
                for url_match in url_matches:
                    if len(url_match) > 3 and '.' not in url_match.split('/')[-1]:
                        js_info['endpoints'].append(url_match)
                        self.endpoints.add(url_match)
                
                # Extract parameters
                param_patterns = [
                    r'["\']([a-zA-Z_][a-zA-Z0-9_]*)["\']:\s*',  # Object keys
                    r'\?([a-zA-Z_][a-zA-Z0-9_]*)=',  # Query parameters
                    r'params\[["\'"]([^"\']+)["\'"]',  # params array
                ]
                
                for pattern in param_patterns:
                    matches = re.findall(pattern, content)
                    for match in matches:
                        js_info['parameters'].append(match)
                
                # Search for secrets
                for secret_name, secret_pattern in self.secret_patterns.items():
                    matches = re.findall(secret_pattern, content, re.IGNORECASE | re.MULTILINE)
                    for match in matches:
                        secret_value = match if isinstance(match, str) else match[0] if match else ""
                        if secret_value and len(secret_value) > 10:
                            js_info['secrets'].append({
                                'type': secret_name,
                                'value': secret_value[:50] + '...' if len(secret_value) > 50 else secret_value
                            })
                            self.secrets_found.append({
                                'type': secret_name,
                                'location': js_url,
                                'value': secret_value[:100]
                            })
                            self.log(f"    🔥 SECRET FOUND: {secret_name} in {js_url}", Colors.FAIL)
                
                # Extract comments (might contain useful info)
                comment_pattern = r'//.*?$|/\*.*?\*/'
                comments = re.findall(comment_pattern, content, re.MULTILINE | re.DOTALL)
                js_info['comments'] = [c.strip() for c in comments[:20]]  # First 20 comments
                
                self.js_files.append(js_info)
                
                if js_info['api_calls']:
                    self.log(f"      → Found {len(js_info['api_calls'])} API calls", Colors.WARNING)
                if js_info['secrets']:
                    self.log(f"      → Found {len(js_info['secrets'])} secrets!", Colors.FAIL)
                
        except Exception as e:
            self.log(f"    Error analyzing {js_url}: {str(e)}", Colors.WARNING)
    
    # ============ ENDPOINT DISCOVERY ============
    
    def discover_endpoints(self):
        """Discover additional endpoints through various methods"""
        self.log(f"[+] Advanced endpoint discovery...", Colors.OKCYAN)
        
        endpoint_wordlist = [
            # API endpoints
            '/api/v1/users', '/api/v1/login', '/api/v1/auth', '/api/v1/admin',
            '/api/v2/users', '/api/v2/login', '/api/v2/auth',
            '/api/users', '/api/login', '/api/register', '/api/token',
            '/api/user', '/api/me', '/api/profile', '/api/settings',
            '/api/config', '/api/status', '/api/health', '/api/version',
            
            # GraphQL
            '/graphql', '/graphiql', '/graphql/console', '/api/graphql',
            
            # REST patterns
            '/rest/v1/', '/rest/v2/', '/rest/api',
            
            # Admin panels
            '/admin', '/admin/', '/admin/login', '/admin/dashboard',
            '/administrator', '/wp-admin', '/cpanel', '/phpmyadmin',
            '/adminer', '/admin-panel', '/control-panel', '/management',
            
            # Auth endpoints
            '/login', '/signin', '/signup', '/register', '/logout',
            '/auth', '/auth/login', '/auth/register', '/authenticate',
            '/oauth', '/oauth/callback', '/oauth2/callback',
            '/sso', '/saml', '/saml2',
            
            # File upload/download
            '/upload', '/uploads', '/download', '/downloads',
            '/files', '/file', '/assets', '/media',
            
            # Config files
            '/config', '/config.json', '/config.php', '/configuration',
            '/settings', '/settings.json', '/app.config',
            
            # Debug/Info
            '/debug', '/console', '/trace', '/phpinfo.php',
            '/info.php', '/test.php', '/server-status',
            
            # Documentation
            '/docs', '/documentation', '/swagger', '/swagger-ui',
            '/api-docs', '/redoc', '/openapi.json',
            
            # WebSocket
            '/ws', '/websocket', '/socket.io', '/sockjs',
            
            # Mobile API
            '/mobile/api', '/app/api', '/android/api', '/ios/api',
            
            # Internal
            '/internal', '/internal/api', '/private', '/private/api',
        ]
        
        for host in list(self.live_hosts)[:10]:
            for protocol in ['https', 'http']:
                base_url = f"{protocol}://{host}"
                
                def check_endpoint(endpoint):
                    try:
                        url = urljoin(base_url, endpoint)
                        response = requests.get(url, timeout=5, verify=False, allow_redirects=False)
                        
                        if response.status_code in [200, 201, 301, 302, 401, 403]:
                            self.endpoints.add(endpoint)
                            return {
                                'endpoint': endpoint,
                                'url': url,
                                'status': response.status_code,
                                'size': len(response.content),
                                'content_type': response.headers.get('Content-Type', '')
                            }
                    except:
                        pass
                    return None
                
                with ThreadPoolExecutor(max_workers=20) as executor:
                    futures = [executor.submit(check_endpoint, ep) for ep in endpoint_wordlist]
                    for future in as_completed(futures):
                        result = future.result()
                        if result:
                            self.log(f"    ENDPOINT: {result['url']} [{result['status']}]", Colors.OKGREEN)
                            
                            # If it's an API endpoint, check for common HTTP methods
                            if '/api/' in result['endpoint']:
                                self.check_http_methods(result['url'])
    
    def check_http_methods(self, url):
        """Check which HTTP methods are allowed"""
        methods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']
        allowed = []
        
        try:
            response = requests.options(url, timeout=5, verify=False)
            allow_header = response.headers.get('Allow', '')
            if allow_header:
                self.log(f"      Methods allowed: {allow_header}", Colors.WARNING)
        except:
            pass
    
    # ============ SENSITIVE FILE DISCOVERY ============
    
    def discover_sensitive_files(self):
        """Find sensitive files and directories"""
        self.log(f"[+] Scanning for sensitive files...", Colors.OKCYAN)
        
        sensitive_paths = [
            # Git
            '/.git/HEAD', '/.git/config', '/.git/index', '/.gitignore',
            
            # Environment
            '/.env', '/.env.local', '/.env.production', '/.env.development',
            '/.env.backup', '/.env.old', '/.env.save',
            
            # Config files
            '/config.json', '/config.php', '/config.yaml', '/config.yml',
            '/configuration.php', '/settings.php', '/database.yml',
            '/app.config', '/web.config', '/application.properties',
            
            # Backups
            '/backup.zip', '/backup.sql', '/backup.tar.gz', '/db.sql',
            '/database.sql', '/dump.sql', '/site-backup.zip',
            
            # AWS/Cloud
            '/.aws/credentials', '/.aws/config', '/credentials',
            '/.azure/credentials', '/.dockerenv',
            
            # SSH
            '/.ssh/id_rsa', '/.ssh/id_rsa.pub', '/.ssh/authorized_keys',
            
            # Logs
            '/error.log', '/access.log', '/debug.log', '/app.log',
            '/error_log', '/errors.log', '/development.log',
            
            # PHP
            '/phpinfo.php', '/info.php', '/test.php', '/shell.php',
            '/c99.php', '/c100.php', '/r57.php',
            
            # Database
            '/adminer.php', '/phpmyadmin', '/mysql', '/db_admin',
            
            # Package files
            '/package.json', '/composer.json', '/package-lock.json',
            '/composer.lock', '/yarn.lock', '/Gemfile', '/Gemfile.lock',
            '/requirements.txt', '/Pipfile', '/pom.xml',
            
            # Documentation
            '/README.md', '/CHANGELOG.md', '/TODO.md', '/INSTALL.md',
            
            # Other
            '/server-status', '/server-info', '/.htaccess', '/.htpasswd',
            '/crossdomain.xml', '/clientaccesspolicy.xml',
            '/robots.txt', '/sitemap.xml', '/security.txt',
            '/.well-known/security.txt',
        ]
        
        for host in list(self.live_hosts)[:10]:
            for protocol in ['https', 'http']:
                base_url = f"{protocol}://{host}"
                
                def check_file(path):
                    try:
                        url = urljoin(base_url, path)
                        response = requests.get(url, timeout=5, verify=False, allow_redirects=False)
                        
                        if response.status_code == 200:
                            file_info = {
                                'url': url,
                                'path': path,
                                'size': len(response.content),
                                'content_type': response.headers.get('Content-Type', ''),
                                'severity': 'HIGH' if any(x in path for x in ['.git', '.env', 'backup', '.aws', '.ssh', '.sql']) else 'MEDIUM'
                            }
                            self.sensitive_files.append(file_info)
                            return file_info
                    except:
                        pass
                    return None
                
                with ThreadPoolExecutor(max_workers=20) as executor:
                    futures = [executor.submit(check_file, path) for path in sensitive_paths]
                    for future in as_completed(futures):
                        result = future.result()
                        if result:
                            self.log(f"    🔥 SENSITIVE FILE: {result['url']} [{result['severity']}]", Colors.FAIL)
    
    # ============ PARAMETER DISCOVERY ============
    
    def discover_parameters(self):
        """Discover parameters from various sources"""
        self.log(f"[+] Parameter discovery and analysis...", Colors.OKCYAN)
        
        # Common parameters to test
        common_params = [
            'id', 'user', 'username', 'email', 'page', 'lang', 'language',
            'search', 'q', 'query', 'keyword', 'filter', 'sort', 'order',
            'category', 'cat', 'type', 'format', 'callback', 'redirect',
            'url', 'uri', 'path', 'file', 'folder', 'dir', 'directory',
            'debug', 'test', 'mode', 'view', 'show', 'admin', 'token',
            'api_key', 'key', 'secret', 'password', 'pass', 'pwd',
        ]
        
        # Parameters already found from JS and Wayback
        all_params = set(common_params)
        for params_set in self.parameters.values():
            all_params.update(params_set)
        
        self.log(f"    Discovered {len(all_params)} unique parameters", Colors.OKGREEN)
        
        # Save parameters by category
        param_categories = {
            'sensitive': [],
            'injection_points': [],
            'common': []
        }
        
        for param in all_params:
            param_lower = param.lower()
            if any(x in param_lower for x in ['key', 'token', 'secret', 'password', 'auth']):
                param_categories['sensitive'].append(param)
            elif any(x in param_lower for x in ['id', 'file', 'url', 'path', 'redirect', 'callback']):
                param_categories['injection_points'].append(param)
            else:
                param_categories['common'].append(param)
        
        for category, params in param_categories.items():
            if params:
                self.log(f"    {category.upper()}: {len(params)} parameters", Colors.WARNING)
    
    # ============ REPORTING ============
    
    def generate_comprehensive_report(self):
        """Generate detailed reports"""
        self.log(f"[+] Generating comprehensive reports...", Colors.OKCYAN)
        
        # Main JSON report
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
            },
            'subdomains': list(self.subdomains),
            'live_hosts': list(self.live_hosts),
            'js_files': self.js_files,
            'endpoints': list(self.endpoints),
            'api_endpoints': list(self.api_endpoints),
            'parameters': {k: list(v) for k, v in self.parameters.items()},
            'secrets': self.secrets_found,
            'sensitive_files': self.sensitive_files,
        }
        
        json_file = f"{self.output_dir}/{self.domain}_full_report.json"
        with open(json_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        # Endpoints file
        endpoints_file = f"{self.output_dir}/{self.domain}_endpoints.txt"
        with open(endpoints_file, 'w') as f:
            for endpoint in sorted(self.endpoints):
                f.write(f"{endpoint}\n")
        
        # API endpoints file
        api_file = f"{self.output_dir}/{self.domain}_api_endpoints.txt"
        with open(api_file, 'w') as f:
            for api in sorted(self.api_endpoints):
                f.write(f"{api}\n")
        
        # JavaScript files file
        js_file = f"{self.output_dir}/{self.domain}_javascript_files.txt"
        with open(js_file, 'w') as f:
            for js in self.js_files:
                f.write(f"{js['url']}\n")
                f.write(f"  Size: {js['size']} bytes\n")
                if js['api_calls']:
                    f.write(f"  API Calls: {len(js['api_calls'])}\n")
                if js['secrets']:
                    f.write(f"  Secrets: {len(js['secrets'])} ⚠️\n")
                f.write("\n")
        
        # Secrets file (CRITICAL)
        if self.secrets_found:
            secrets_file = f"{self.output_dir}/{self.domain}_SECRETS_FOUND.txt"
            with open(secrets_file, 'w') as f:
                f.write("=" * 80 + "\n")
                f.write("CRITICAL: SECRETS FOUND\n")
                f.write("=" * 80 + "\n\n")
                for secret in self.secrets_found:
                    f.write(f"Type: {secret['type']}\n")
                    f.write(f"Location: {secret['location']}\n")
                    f.write(f"Value: {secret['value']}\n")
                    f.write("-" * 80 + "\n")
        
        # Parameters file
        params_file = f"{self.output_dir}/{self.domain}_parameters.txt"
        with open(params_file, 'w') as f:
            all_params = set()
            for params_set in self.parameters.values():
                all_params.update(params_set)
            for param in sorted(all_params):
                f.write(f"{param}\n")
        
        # Text summary
        summary_file = f"{self.output_dir}/{self.domain}_SUMMARY.txt"
        with open(summary_file, 'w') as f:
            f.write("=" * 80 + "\n")
            f.write(f"ADVANCED RECONNAISSANCE REPORT - {self.domain}\n")
            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 80 + "\n\n")
            
            f.write("SUMMARY\n")
            f.write("-" * 80 + "\n")
            f.write(f"Subdomains Found: {len(self.subdomains)}\n")
            f.write(f"Live Hosts: {len(self.live_hosts)}\n")
            f.write(f"JavaScript Files: {len(self.js_files)}\n")
            f.write(f"Endpoints Discovered: {len(self.endpoints)}\n")
            f.write(f"API Endpoints: {len(self.api_endpoints)}\n")
            f.write(f"Secrets Found: {len(self.secrets_found)} {'⚠️ CRITICAL' if self.secrets_found else ''}\n")
            f.write(f"Sensitive Files: {len(self.sensitive_files)}\n")
            f.write(f"Wayback URLs: {len(self.wayback_urls)}\n")
            f.write("\n")
            
            if self.secrets_found:
                f.write("🔥 CRITICAL FINDINGS 🔥\n")
                f.write("-" * 80 + "\n")
                for secret in self.secrets_found[:10]:  # First 10
                    f.write(f"[{secret['type']}] Found in: {secret['location']}\n")
                f.write("\n")
            
            if self.sensitive_files:
                f.write("SENSITIVE FILES\n")
                f.write("-" * 80 + "\n")
                for file_info in self.sensitive_files[:20]:  # First 20
                    f.write(f"[{file_info['severity']}] {file_info['url']}\n")
                f.write("\n")
        
        self.log(f"\n{'='*80}", Colors.HEADER)
        self.log(f"SCAN COMPLETE! 🎯", Colors.OKGREEN)
        self.log(f"{'='*80}", Colors.HEADER)
        self.log(f"Subdomains: {len(self.subdomains)}", Colors.OKGREEN)
        self.log(f"Live Hosts: {len(self.live_hosts)}", Colors.OKGREEN)
        self.log(f"JavaScript Files: {len(self.js_files)}", Colors.OKGREEN)
        self.log(f"Endpoints: {len(self.endpoints)}", Colors.OKGREEN)
        self.log(f"API Endpoints: {len(self.api_endpoints)}", Colors.OKGREEN)
        
        if self.secrets_found:
            self.log(f"🔥 SECRETS FOUND: {len(self.secrets_found)} 🔥", Colors.FAIL)
        if self.sensitive_files:
            self.log(f"⚠️  Sensitive Files: {len(self.sensitive_files)}", Colors.WARNING)
        
        self.log(f"\nReports saved:", Colors.OKCYAN)
        self.log(f"  📄 {json_file}", Colors.OKBLUE)
        self.log(f"  📄 {endpoints_file}", Colors.OKBLUE)
        self.log(f"  📄 {api_file}", Colors.OKBLUE)
        self.log(f"  📄 {js_file}", Colors.OKBLUE)
        if self.secrets_found:
            self.log(f"  🔥 {secrets_file} 🔥", Colors.FAIL)
        self.log(f"  📄 {params_file}", Colors.OKBLUE)
        self.log(f"  📄 {summary_file}", Colors.OKBLUE)
    
    def run_full_recon(self):
        """Execute complete reconnaissance"""
        self.log(f"\n{'='*80}", Colors.HEADER)
        self.log(f"ADVANCED RECON MASTER v2.0", Colors.HEADER)
        self.log(f"Target: {self.domain}", Colors.HEADER)
        self.log(f"{'='*80}\n", Colors.HEADER)
        
        start_time = time.time()
        
        # Phase 1: Subdomain Enumeration
        self.log(f"\n{'='*60}", Colors.HEADER)
        self.log(f"PHASE 1: SUBDOMAIN ENUMERATION", Colors.HEADER)
        self.log(f"{'='*60}", Colors.HEADER)
        self.enumerate_subdomains_crtsh()
        self.enumerate_subdomains_dns()
        
        # Phase 2: Wayback Machine
        self.log(f"\n{'='*60}", Colors.HEADER)
        self.log(f"PHASE 2: WAYBACK MACHINE ANALYSIS", Colors.HEADER)
        self.log(f"{'='*60}", Colors.HEADER)
        self.fetch_wayback_urls()
        
        # Phase 3: Live Host Detection
        self.log(f"\n{'='*60}", Colors.HEADER)
        self.log(f"PHASE 3: LIVE HOST DETECTION", Colors.HEADER)
        self.log(f"{'='*60}", Colors.HEADER)
        if self.subdomains:
            self.check_live_hosts()
        
        # Phase 4: JavaScript Analysis
        self.log(f"\n{'='*60}", Colors.HEADER)
        self.log(f"PHASE 4: JAVASCRIPT FILE DISCOVERY & ANALYSIS", Colors.HEADER)
        self.log(f"{'='*60}", Colors.HEADER)
        if self.live_hosts:
            self.discover_js_files()
        
        # Phase 5: Endpoint Discovery
        self.log(f"\n{'='*60}", Colors.HEADER)
        self.log(f"PHASE 5: ENDPOINT DISCOVERY", Colors.HEADER)
        self.log(f"{'='*60}", Colors.HEADER)
        if self.live_hosts:
            self.discover_endpoints()
        
        # Phase 6: Sensitive Files
        self.log(f"\n{'='*60}", Colors.HEADER)
        self.log(f"PHASE 6: SENSITIVE FILE SCANNING", Colors.HEADER)
        self.log(f"{'='*60}", Colors.HEADER)
        if self.live_hosts:
            self.discover_sensitive_files()
        
        # Phase 7: Parameter Discovery
        self.log(f"\n{'='*60}", Colors.HEADER)
        self.log(f"PHASE 7: PARAMETER DISCOVERY", Colors.HEADER)
        self.log(f"{'='*60}", Colors.HEADER)
        self.discover_parameters()
        
        # Final Report
        self.log(f"\n{'='*60}", Colors.HEADER)
        self.log(f"GENERATING REPORTS", Colors.HEADER)
        self.log(f"{'='*60}", Colors.HEADER)
        self.generate_comprehensive_report()
        
        elapsed = time.time() - start_time
        self.log(f"\n⏱️  Total scan time: {elapsed:.2f} seconds", Colors.OKCYAN)

def main():
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    
    parser = argparse.ArgumentParser(
        description='Advanced Recon Master - Deep Asset Discovery',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python3 advanced_recon.py -d example.com
  python3 advanced_recon.py -d example.com -o recon_results
        '''
    )
    
    parser.add_argument('-d', '--domain', required=True, help='Target domain')
    parser.add_argument('-o', '--output', default='advanced_recon', help='Output directory')
    
    args = parser.parse_args()
    
    domain = args.domain.lower().strip()
    if domain.startswith('http'):
        domain = urlparse(domain).netloc
    
    print(f"""
{Colors.HEADER}
╔═╗╔╦╗╦  ╦╔═╗╔╗╔╔═╗╔═╗╔╦╗  ╦═╗╔═╗╔═╗╔═╗╔╗╔
╠═╣ ║║╚╗╔╝╠═╣║║║║  ║╣  ║║  ╠╦╝║╣ ║  ║ ║║║║
╩ ╩═╩╝ ╚╝ ╩ ╩╝╚╝╚═╝╚═╝═╩╝  ╩╚═╚═╝╚═╝╚═╝╝╚╝
{Colors.ENDC}
Deep Asset Discovery | JS Analysis | Secret Detection
Target: {Colors.OKGREEN}{domain}{Colors.ENDC}
    """)
    
    recon = AdvancedReconMaster(domain, args.output)
    recon.run_full_recon()

if __name__ == '__main__':
    main()
