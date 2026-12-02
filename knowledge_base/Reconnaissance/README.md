# Reconnaissance

## Summary

Reconnaissance is the first phase of any penetration test — gathering information about the target to identify attack surfaces, technologies, and potential vulnerabilities. It is divided into passive recon (no direct interaction with the target) and active recon (direct interaction). Thorough recon is the difference between a successful engagement and a wasted one.

## Tools

| Tool | Category | Description |
|------|----------|-------------|
| Nmap | Port scanning | Network discovery and service enumeration |
| Masscan | Port scanning | High-speed port scanner (10M packets/sec) |
| RustScan | Port scanning | Fast port scanner that feeds into Nmap |
| Subfinder | Subdomain enum | Passive subdomain discovery |
| Amass | Subdomain enum | Comprehensive attack surface mapping |
| Assetfinder | Subdomain enum | Fast subdomain finder |
| ffuf | Web fuzzing | Fast web fuzzer for dirs, vhosts, params |
| gobuster | Web fuzzing | Directory/DNS/vhost brute-forcer |
| feroxbuster | Web fuzzing | Recursive content discovery |
| Nuclei | Vuln scanning | Template-based vulnerability scanner |
| Nikto | Vuln scanning | Web server scanner |
| WhatWeb | Fingerprinting | Web technology identifier |
| Wappalyzer | Fingerprinting | Browser extension for tech detection |
| httpx | HTTP probing | Fast HTTP toolkit for alive checking |
| theHarvester | OSINT | Email, subdomain, IP harvester |
| Shodan | Search engine | Internet-connected device search |
| Censys | Search engine | Internet-wide scan data |
| Fofa | Search engine | Cyberspace search engine |
| SpiderFoot | OSINT | Automated OSINT framework |
| Recon-ng | OSINT | Web reconnaissance framework |

---

## Passive Reconnaissance

### WHOIS and DNS Records

```bash
# WHOIS lookup
whois target.com
whois -h whois.arin.net TARGET_IP

# DNS records
dig target.com ANY
dig target.com A
dig target.com AAAA
dig target.com MX
dig target.com NS
dig target.com TXT
dig target.com SOA
dig target.com CNAME

# Specific nameserver query
dig @8.8.8.8 target.com ANY

# Reverse DNS
dig -x TARGET_IP
nslookup TARGET_IP

# DNS zone transfer attempt
dig axfr @ns1.target.com target.com
host -t axfr target.com ns1.target.com

# DNSRecon
dnsrecon -d target.com -t std
dnsrecon -d target.com -t axfr
dnsrecon -d target.com -t brt -D /usr/share/wordlists/dnsmap.txt

# fierce
fierce --domain target.com

# Check for DNS cache snooping
dig @ns1.target.com www.internal.target.com +norecurse
```

### Subdomain Enumeration

```bash
# Subfinder (fastest, passive only)
subfinder -d target.com -o subdomains.txt
subfinder -d target.com -all -o subdomains.txt  # All sources
subfinder -d target.com -recursive -o subdomains.txt

# Amass (most comprehensive)
amass enum -d target.com -o subdomains.txt
amass enum -d target.com -passive -o subdomains.txt  # Passive only
amass enum -d target.com -active -brute -o subdomains.txt  # Active + brute
amass intel -d target.com -whois  # Find related domains via WHOIS

# Assetfinder
assetfinder --subs-only target.com | tee subdomains.txt

# Combine and deduplicate
cat subfinder.txt amass.txt assetfinder.txt | sort -u > all_subdomains.txt

# Check which are alive
cat all_subdomains.txt | httpx -silent -status-code -title -tech-detect -o alive.txt
cat all_subdomains.txt | httprobe > alive_urls.txt

# DNSx for bulk DNS resolution
cat all_subdomains.txt | dnsx -silent -a -resp -o resolved.txt

# Find subdomain takeover candidates
# subzy
subzy run --targets subdomains.txt
# nuclei with takeover templates
nuclei -l alive.txt -t takeovers/
```

### Certificate Transparency Logs

```bash
# crt.sh (most common)
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | sort -u

# censys.io certificates
# API: https://search.censys.io/api

# certspotter
curl -s "https://api.certspotter.com/v1/issuances?domain=target.com&include_subdomains=true&expand=dns_names" | jq -r '.[].dns_names[]' | sort -u

# Google Transparency Report
# https://transparencyreport.google.com/https/certificates
```

### Shodan / Censys / Fofa

```bash
# Shodan CLI
shodan search "hostname:target.com"
shodan search "ssl:target.com"
shodan search "org:\"Target Company\""
shodan host TARGET_IP
shodan search "http.title:\"Company Dashboard\" port:443"

# Shodan dorks
# ssl.cert.subject.cn:"target.com"
# http.favicon.hash:HASH_VALUE
# org:"Company Name"
# net:"192.168.1.0/24"
# port:9200 "elastic"
# http.title:"Dashboard" country:"US"
# product:"Apache httpd" version:"2.4.49"  (CVE-2021-41773)

# Censys
censys search "services.tls.certificates.leaf.subject.common_name: target.com"
censys search "services.http.response.html_title: \"Company\""

# Fofa
# host="target.com"
# ip="TARGET_IP"
# cert="target.com"
# title="Company Name"
# body="Powered by Company"
# header="X-Custom-Header"
# icon_hash="HASH"  (favicon hash, same concept as Shodan)
```

### Google Dorking

```
# Find subdomains
site:target.com -www

# Find exposed files
site:target.com filetype:pdf
site:target.com filetype:xlsx | filetype:csv | filetype:doc
site:target.com filetype:sql | filetype:bak | filetype:log
site:target.com filetype:env | filetype:cfg | filetype:conf

# Find login pages
site:target.com inurl:login | inurl:signin | inurl:admin
site:target.com intitle:"login" | intitle:"admin"
site:target.com inurl:"/wp-admin" | inurl:"/wp-login"

# Find exposed directories
site:target.com intitle:"Index of /"
site:target.com intitle:"Directory listing"

# Find exposed API docs
site:target.com inurl:"/api/docs" | inurl:"/swagger" | inurl:"/graphql"

# Find sensitive info
site:target.com "password" | "api_key" | "secret" | "token"
site:target.com ext:env | ext:yml "password"
"target.com" inurl:pastebin | inurl:pastie | inurl:gist

# Find error messages (reveals tech stack)
site:target.com "Fatal error" | "Warning:" | "mysql_" | "ORA-"
site:target.com "stack trace" | "traceback" | "Exception"

# Find old/cached versions
cache:target.com
```

### GitHub / GitLab Dorking

```
# Search GitHub for secrets
"target.com" password
"target.com" api_key
"target.com" secret_key
"target.com" AWS_ACCESS_KEY
"target.com" PRIVATE KEY
org:targetorg filename:.env
org:targetorg filename:wp-config.php
org:targetorg filename:credentials
org:targetorg filename:id_rsa
org:targetorg extension:pem private
org:targetorg "jdbc:" password
org:targetorg "mongodb://" password

# Tools for automated GitHub secret scanning
# truffleHog
trufflehog github --org=targetorg
trufflehog git https://github.com/targetorg/repo.git

# gitdorker
python3 gitdorker.py -tf tokens.txt -q target.com -d dorks/medium_dorks.txt

# gitleaks
gitleaks detect --source=/path/to/repo
gitleaks detect --source=https://github.com/targetorg/repo.git
```

### Wayback Machine

```bash
# waybackurls
echo "target.com" | waybackurls | tee wayback_urls.txt

# gau (GetAllUrls) — multiple sources
gau target.com | tee all_urls.txt
gau --subs target.com  # Include subdomains

# Filter for interesting files
cat all_urls.txt | grep -iE "\.(js|json|xml|config|env|sql|bak|log|yml|yaml|toml|ini|conf|cfg|txt|md)$"
cat all_urls.txt | grep -iE "(api|admin|internal|staging|dev|test|debug|backup)"

# Check for deleted/modified sensitive files
cat all_urls.txt | grep -iE "robots\.txt|sitemap\.xml|\.git|\.env|\.DS_Store|web\.config"
```

### Social Media OSINT

```bash
# theHarvester — emails, subdomains, IPs
theHarvester -d target.com -b all
theHarvester -d target.com -b google,bing,linkedin,dnsdumpster

# Hunter.io — email format discovery
# API: https://api.hunter.io/v2/domain-search?domain=target.com

# linkedin2username — build username lists from LinkedIn
python3 linkedin2username.py -c COMPANY_ID

# Social media username search
# sherlock
sherlock username

# Common username formats
# first.last, flast, firstl, first_last, first-last
# Generate with: namemash.py from known employee names
```

---

## Active Reconnaissance

### Port Scanning with Nmap

```bash
# Fast initial scan
nmap -sC -sV -oA nmap/initial TARGET_IP
nmap -p- --min-rate 5000 -oA nmap/allports TARGET_IP

# RustScan for speed, then Nmap for details
rustscan -a TARGET_IP -- -sC -sV -oA nmap/rustscan

# Comprehensive scan
nmap -sC -sV -p- -oA nmap/full TARGET_IP

# UDP scan (slow but important)
nmap -sU --top-ports 100 -oA nmap/udp TARGET_IP
# Common important UDP: 53 (DNS), 67 (DHCP), 69 (TFTP), 123 (NTP),
# 161 (SNMP), 162 (SNMP Trap), 500 (IKE/IPsec), 1434 (MSSQL)

# Subnet scan
nmap -sn SUBNET/24 -oA nmap/pingsweep  # Host discovery
nmap -p 21,22,80,443,445,3389,8080 SUBNET/24 --open -oA nmap/quickscan

# Vulnerability scanning with Nmap scripts
nmap --script vuln TARGET_IP
nmap --script "smb-vuln-*" TARGET_IP
nmap --script "http-vuln-*" TARGET_IP
nmap -p 445 --script smb-vuln-ms17-010 TARGET_IP  # EternalBlue
nmap -p 443 --script ssl-heartbleed TARGET_IP

# Service-specific enumeration
nmap -p 139,445 --script smb-enum-shares,smb-enum-users TARGET_IP
nmap -p 25 --script smtp-enum-users TARGET_IP
nmap -p 161 --script snmp-brute,snmp-info TARGET_IP
nmap -p 389 --script ldap-search TARGET_IP
nmap -p 1433 --script ms-sql-info TARGET_IP

# Masscan — extremely fast port scanning
masscan -p1-65535 TARGET_IP --rate=10000 -oG masscan_output.txt
masscan -p80,443,8080,8443 SUBNET/24 --rate=100000

# Timing templates
# -T0 (paranoid), -T1 (sneaky), -T2 (polite), -T3 (normal), -T4 (aggressive), -T5 (insane)

# Output formats
# -oN normal, -oX XML, -oG grepable, -oA all formats
```

### Service Enumeration

```bash
# SMB
netexec smb TARGET_IP
smbclient -L //TARGET_IP -N  # Null session
enum4linux-ng -A TARGET_IP
smbmap -H TARGET_IP
smbmap -H TARGET_IP -u null -p ""

# SNMP
snmpwalk -c public -v2c TARGET_IP
snmpwalk -c public -v2c TARGET_IP 1.3.6.1.4.1.77.1.2.25  # Windows users
onesixtyone -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt TARGET_IP

# LDAP
ldapsearch -x -H ldap://TARGET_IP -b "DC=domain,DC=com"
ldapsearch -x -H ldap://TARGET_IP -b "" -s base "(objectclass=*)" namingContexts

# NFS
showmount -e TARGET_IP

# DNS
dig @TARGET_IP target.com axfr
dnsrecon -d target.com -n TARGET_IP

# SMTP
smtp-user-enum -M VRFY -U users.txt -t TARGET_IP
smtp-user-enum -M RCPT -U users.txt -t TARGET_IP

# RPC
rpcclient -U "" -N TARGET_IP
> srvinfo
> enumdomusers
> enumdomgroups
> querydominfo
```

### Web Technology Fingerprinting

```bash
# WhatWeb
whatweb http://TARGET_IP
whatweb -a 3 http://TARGET_IP  # Aggressive mode
whatweb -i urls.txt  # Batch scan

# Wappalyzer CLI
wappalyzer http://TARGET_IP

# httpx — probe alive hosts with tech detection
cat subdomains.txt | httpx -silent -status-code -title -tech-detect -content-length -follow-redirects

# curl headers
curl -I http://TARGET_IP
curl -v http://TARGET_IP 2>&1 | grep -iE "(server|x-powered|x-aspnet|set-cookie)"

# Technology indicators in headers
# Server: Apache/2.4.49, nginx/1.21.0, IIS/10.0
# X-Powered-By: PHP/7.4.3, Express, ASP.NET
# X-AspNet-Version: 4.0.30319
# X-Generator: WordPress 6.4, Drupal 10
# Set-Cookie: JSESSIONID (Java), PHPSESSID (PHP), ASP.NET_SessionId (.NET)

# Favicon hash for Shodan
# Python: import mmh3, requests, codecs
# response = requests.get('http://TARGET/favicon.ico')
# favicon_hash = mmh3.hash(codecs.lookup('base64').encode(response.content)[0])
# Then search Shodan: http.favicon.hash:HASH

# Check common paths for tech hints
curl -s http://TARGET/robots.txt
curl -s http://TARGET/sitemap.xml
curl -s http://TARGET/crossdomain.xml
curl -s http://TARGET/.well-known/security.txt
curl -s http://TARGET/humans.txt
```

### Directory and File Brute-Force

```bash
# ffuf — fastest, most flexible
ffuf -u http://TARGET/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -mc 200,301,302,403 -t 100
ffuf -u http://TARGET/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt -mc 200,301,302,403 -t 100

# Recursive
ffuf -u http://TARGET/FUZZ -w wordlist.txt -recursion -recursion-depth 3 -mc 200,301,302

# Filter by size (hide default pages)
ffuf -u http://TARGET/FUZZ -w wordlist.txt -fs 4242
ffuf -u http://TARGET/FUZZ -w wordlist.txt -fw 100  # Filter by word count
ffuf -u http://TARGET/FUZZ -w wordlist.txt -fl 10   # Filter by line count

# File extension scanning
ffuf -u http://TARGET/FUZZ -w wordlist.txt -e .php,.asp,.aspx,.jsp,.html,.js,.txt,.bak,.old,.zip

# gobuster
gobuster dir -u http://TARGET -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt -t 50 -o gobuster.txt
gobuster dir -u http://TARGET -w wordlist.txt -x php,txt,html,bak -t 50

# feroxbuster (Rust, recursive by default)
feroxbuster -u http://TARGET -w wordlist.txt -t 100 -d 3 -x php,html,txt

# Common interesting paths
# /.git/HEAD, /.git/config (git exposure)
# /.env, /.env.bak (environment files)
# /web.config, /wp-config.php.bak (config backups)
# /server-status, /server-info (Apache status)
# /actuator, /actuator/env (Spring Boot)
# /api/swagger.json, /api/v1/docs (API docs)
# /graphql, /graphiql (GraphQL)
# /phpinfo.php (PHP info)
# /elmah.axd (.NET error log)
# /.DS_Store (macOS metadata — parse with ds_store tool)
# /crossdomain.xml (Flash/Flex — overly permissive?)
```

### Virtual Host Discovery

```bash
# ffuf vhost fuzzing
ffuf -u http://TARGET -H "Host: FUZZ.target.com" -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -fs SIZE_OF_DEFAULT

# gobuster vhost
gobuster vhost -u http://TARGET -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt --append-domain

# Common hidden vhosts
# dev.target.com, staging.target.com, test.target.com
# internal.target.com, admin.target.com, api.target.com
# jenkins.target.com, gitlab.target.com, grafana.target.com
# monitor.target.com, status.target.com, docs.target.com
```

### API Endpoint Discovery

```bash
# Check for exposed API documentation
curl http://TARGET/swagger.json
curl http://TARGET/api-docs
curl http://TARGET/swagger/v1/swagger.json
curl http://TARGET/openapi.json
curl http://TARGET/v2/api-docs  # Spring Boot
curl http://TARGET/.well-known/openapi
curl http://TARGET/graphql?query={__schema{types{name}}}  # GraphQL introspection

# Fuzz API endpoints
ffuf -u http://TARGET/api/v1/FUZZ -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt -mc 200,201,401,403,405
ffuf -u http://TARGET/api/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common-api-endpoints-mazen160.txt

# API parameter discovery with Arjun
arjun -u http://TARGET/api/endpoint -m GET
arjun -u http://TARGET/api/endpoint -m POST -c 50

# Kiterunner — API-aware content discovery
kr scan http://TARGET -w /path/to/routes-large.kite
```

### JavaScript Analysis

```bash
# Extract JavaScript files
# From page source
curl -s http://TARGET | grep -oP 'src="[^"]*\.js"' | sed 's/src="//;s/"//'

# From Burp/ZAP sitemaps, or:
gau target.com | grep "\.js$" | sort -u > js_files.txt
waybackurls target.com | grep "\.js$" | sort -u >> js_files.txt

# Download all JS files
cat js_files.txt | xargs -I{} wget {} -P js_downloads/

# Extract endpoints and secrets from JS
# LinkFinder
python3 linkfinder.py -i http://TARGET/static/app.js -o cli
python3 linkfinder.py -i http://TARGET -d -o results.html  # Full domain

# SecretFinder
python3 SecretFinder.py -i http://TARGET/static/app.js -o cli

# Manual regex for secrets in JS
grep -rE "(api[_-]?key|apikey|secret|token|password|auth|credential|private.key|access.key|client.secret)" js_downloads/
grep -rE "(AIza[0-9A-Za-z-_]{35})" js_downloads/  # Google API key
grep -rE "(AKIA[0-9A-Z]{16})" js_downloads/  # AWS access key
grep -rE "([a-zA-Z0-9+/]{40})" js_downloads/  # Generic base64 tokens

# Source map files (may contain original source)
curl http://TARGET/static/app.js.map
# If found, extract with: unwebpack-sourcemap
```

---

## Network Mapping

```bash
# Discover live hosts
nmap -sn SUBNET/24 -oG - | grep "Up" | awk '{print $2}'
arp-scan -l  # Local subnet

# Traceroute for network topology
traceroute TARGET_IP
traceroute -T TARGET_IP  # TCP traceroute (more reliable)

# Network segmentation testing
for subnet in 10.0.0 10.0.1 10.0.2 172.16.0 192.168.0 192.168.1; do
  ping -c 1 -W 1 ${subnet}.1 &>/dev/null && echo "${subnet}.0/24 is reachable"
done
```

---

## Vulnerability Scanning

### Nuclei

```bash
# Basic scan
nuclei -u http://TARGET -o nuclei_results.txt

# Scan list of targets
nuclei -l alive_urls.txt -o nuclei_results.txt

# Scan with specific templates
nuclei -u http://TARGET -t cves/
nuclei -u http://TARGET -t exposures/
nuclei -u http://TARGET -t misconfigurations/
nuclei -u http://TARGET -t takeovers/
nuclei -u http://TARGET -t default-logins/

# Filter by severity
nuclei -u http://TARGET -severity critical,high
nuclei -l targets.txt -severity critical,high,medium -o results.txt

# Specific technology
nuclei -u http://TARGET -tags wordpress
nuclei -u http://TARGET -tags apache
nuclei -u http://TARGET -tags springboot

# Custom templates
nuclei -u http://TARGET -t /path/to/custom-templates/

# Update templates
nuclei -update-templates
```

### Nikto

```bash
# Basic scan
nikto -h http://TARGET

# With specific port and SSL
nikto -h https://TARGET -port 8443 -ssl

# Comprehensive
nikto -h http://TARGET -C all -Tuning x  # All CGI dirs + all tests

# Output to file
nikto -h http://TARGET -o nikto_results.html -Format html
```

---

## Reconnaissance Workflow

```
1. Passive Discovery
   ├── WHOIS & DNS records
   ├── Subdomain enumeration (subfinder + amass + assetfinder + crt.sh)
   ├── Certificate transparency
   ├── Shodan/Censys/Fofa
   ├── Google/GitHub dorking
   ├── Wayback Machine + gau
   └── Email & employee harvesting

2. Active Discovery
   ├── Resolve & probe subdomains (dnsx + httpx)
   ├── Port scanning (nmap/masscan/rustscan)
   ├── Service enumeration
   ├── Technology fingerprinting (whatweb + headers)
   ├── Directory/file brute-force (ffuf)
   ├── Virtual host discovery
   ├── API endpoint discovery
   └── JavaScript analysis

3. Vulnerability Identification
   ├── Nuclei template scanning
   ├── Nmap vuln scripts
   ├── Nikto
   ├── Subdomain takeover checks
   └── Manual verification of findings
```

---

## References

- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Methodology%20and%20Resources/Network%20Discovery
- https://github.com/projectdiscovery/subfinder
- https://github.com/owasp-amass/amass
- https://github.com/projectdiscovery/nuclei
- https://github.com/projectdiscovery/httpx
- https://github.com/ffuf/ffuf
- https://github.com/epi052/feroxbuster
- https://github.com/tomnomnom/waybackurls
- https://github.com/lc/gau
- https://github.com/GerbenJav);do/LinkFinder
- https://nmap.org/book/man.html
- https://github.com/danielmiessler/SecLists
