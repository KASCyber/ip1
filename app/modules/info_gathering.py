from app.modules.securitytrails import securitytrails
import requests
from app.config.settings import Config
import dns.resolver
import dns.exception
import fnmatch
import nmap
import subprocess
import platform
import re
import json
import socket
import ssl
from datetime import datetime
import time

conf = Config()

SecurityTrailsObj = securitytrails(
    api_key=conf.API_KEYS["SECURITY_TRAILS_API_KEY"])


class all_functions:
    dns_records = {}
    other_tls = []
    subdomains_global = []

    def get_archive_history(self, domain):
        """Get the archive history for the given domain from the Wayback Machine."""
        WAYBACK_CDX_API_URL = "http://web.archive.org/cdx/search/cdx"

        try:
            params = {
                "url": f"{domain}/*",
                "output": "json",
                "limit": 20,
                "filter": "statuscode:200",
                "fl": "timestamp,original",
                "collapse": "digest"
            }
            response = requests.get(
                WAYBACK_CDX_API_URL, params=params, timeout=conf.DEFAULT_TIMEOUT)

            if response.status_code == 200:
                data = response.json()

                if len(data) > 1:  # First row in JSON response is usually headers
                    formatted_results = []
                    for row in data[1:]:  # Skip the header row
                        formatted_results.append({
                            "Field": "Timestamp",
                            "Value": f"{row[0][:4]}-{row[0][4:6]}-{row[0][6:8]}"
                        })
                        formatted_results.append({
                            "Field": "Archived URL",
                            "Value": f'<a href="https://web.archive.org/web/{row[0]}/{row[1]}" target="_blank">{row[1]}</a>'
                        })

                    return formatted_results
                else:
                    return [{"Field": "Message", "Value": "No archive history found"}]
            else:
                return [{"Field": "Error", "Value": f"HTTP {response.status_code}"}]

        except requests.RequestException:
            return [{"Field": "Error", "Value": "Request failed"}]

    # fix this
    def get_associated_hosts_hackertarget(self, ip):
        try:
            response = requests.get(
                f"https://api.hackertarget.com/reverseiplookup/?q={ip}", timeout=conf.DEFAULT_TIMEOUT)
            if response.status_code == 200 and "error" not in response.text.lower():
                hosts = response.text.strip().split("\n")
                return hosts
            else:
                return None
        except requests.RequestException as e:
            return None

    def get_domain_info(self, domain):
        """Fetch domain information from DomainsDB and format it for table display."""
        try:
            api_url = f"https://api.domainsdb.info/v1/domains/search?domain={domain}&zone=com"
            response = requests.get(api_url, timeout=conf.DEFAULT_TIMEOUT)

            if response.status_code == 200:
                data = response.json()

                if "domains" in data and len(data["domains"]) > 0:
                    formatted_results = []
                    for domain_info in data["domains"]:
                        formatted_results.append(
                            {"Field": "Domain", "Value": domain_info.get("domain", "N/A")})
                        formatted_results.append(
                            {"Field": "Create Date", "Value": domain_info.get("create_date", "N/A")})
                        formatted_results.append(
                            {"Field": "Update Date", "Value": domain_info.get("update_date", "N/A")})
                        formatted_results.append(
                            {"Field": "Country", "Value": domain_info.get("country", "N/A")})
                        formatted_results.append(
                            {"Field": "Is Dead?", "Value": str(domain_info.get("isDead", "N/A"))})

                        # Ensure A, NS, and MX records are lists; fallback to ["N/A"] if None
                        a_records = domain_info.get("A")
                        ns_records = domain_info.get("NS")
                        mx_records = domain_info.get("MX")

                        a_records = [str(record) for record in a_records] if isinstance(
                            a_records, list) else ["N/A"]
                        ns_records = [str(record) for record in ns_records] if isinstance(
                            ns_records, list) else ["N/A"]
                        mx_records = [str(record) for record in mx_records] if isinstance(
                            mx_records, list) else ["N/A"]

                        formatted_results.append(
                            {"Field": "A Records", "Value": ", ".join(a_records)})
                        formatted_results.append(
                            {"Field": "NS Records", "Value": ", ".join(ns_records)})
                        formatted_results.append(
                            {"Field": "MX Records", "Value": ", ".join(mx_records)})

                    return formatted_results
                else:
                    return [{"Field": "Message", "Value": "No domain info found"}]

            return [{"Field": "Error", "Value": f"HTTP {response.status_code}"}]

        except requests.RequestException:
            return [{"Field": "Error", "Value": "Request failed"}]

    def get_dns_records(self, domain):
        """
        Retrieve DNS records for a given domain.
        Returns a formatted list suitable for display in a table.
        """
        records = []
        record_types = ['A', 'AAAA', 'MX', 'NS', 'CNAME', 'SOA']

        try:
            for record_type in record_types:
                try:
                    answers = dns.resolver.resolve(domain, record_type)
                    record_values = [str(rdata) for rdata in answers]

                    # Append each record type in a structured format
                    records.append(
                        {"Field": record_type, "Value": ", ".join(record_values)})

                except dns.resolver.NoAnswer:
                    records.append(
                        {"Field": record_type, "Value": "No records found"})

                except dns.resolver.NXDOMAIN:
                    return [{"Field": "Error", "Value": f"Domain {domain} does not exist"}]

                except dns.exception.DNSException as e:
                    records.append(
                        {"Field": record_type, "Value": f"Error retrieving record: {e}"})

            return records

        except dns.exception.DNSException as e:
            return [{"Field": "Error", "Value": f"Error retrieving DNS records: {e}"}]

    def check_dns_over_https(self, domain):
        try:
            api_url = f"https://dns.google/resolve?name={domain}&type=A"
            response = requests.get(api_url, timeout=conf.DEFAULT_TIMEOUT)
            if response.status_code == 200:
                return [{"Field": "DoH Status", "Value": f"Supported"}]
            return [{"Field": "DoH Status", "Value": f"Not Supported"}]
        except requests.RequestException as e:
            return [{"Field": "Error", "Value": f"Error retrieving DNS records: {e}"}]

    def check_dnssec(self, domain):
        """
        Checks if DNSSEC is enabled for the given domain.
        Returns a formatted list suitable for display in a table.
        """
        try:
            resolver = dns.resolver.Resolver()
            result = resolver.resolve(domain, 'DNSKEY')

            # Format the result for the frontend
            dnssec_keys = [key.to_text() for key in result]
            return [{"Field": "DNSSEC", "Value": f"{len(dnssec_keys)} keys found"},
                    {"Field": "Keys", "Value": ", ".join(dnssec_keys)}] if dnssec_keys else \
                [{"Field": "DNSSEC", "Value": "No DNSSEC keys found"}]

        except dns.resolver.NoAnswer:
            return [{"Field": "DNSSEC", "Value": "No DNSSEC records found"}]

        except dns.resolver.NXDOMAIN:
            return [{"Field": "Error", "Value": f"Domain {domain} does not exist"}]

        except dns.exception.DNSException as e:
            return [{"Field": "Error", "Value": f"Error retrieving DNSSEC: {e}"}]

    def scan_ports(self, ip):
        """
        Scans the first 1024 ports on the given IP.
        Returns a formatted list suitable for display in a table.
        """
        nm = nmap.PortScanner()
        try:
            nm.scan(ip, '1-1024')
            results = []

            for host in nm.all_hosts():
                for proto in nm[host].all_protocols():
                    for port, details in nm[host][proto].items():
                        results.append({
                            "Field": f"Port {port}/{proto.upper()}",
                            "Value": details.get("state", "unknown")
                        })

            return results if results else [{"Field": "Ports", "Value": "No open ports found"}]

        except Exception as e:
            return [{"Field": "Error", "Value": f"Port scanning failed: {e}"}]

    def fetch_subdomains(self, domain):
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        session = requests.Session()  # Use a session for better performance
        # Mimic a real browser
        session.headers.update({"User-Agent": "Mozilla/5.0"})

        try:
            response = session.get(url, timeout=40)  # Increase timeout
            response.raise_for_status()  # Raise exception for bad responses (4xx, 5xx)

            subdomains = set()
            for entry in response.json():
                # Handle multiple values
                subdomains.update(entry.get('name_value', '').split("\n"))
            self.subdomains_global = list(subdomains)
            return [{"Field": "Subdomain", "Value": sub} for sub in sorted(subdomains)] if subdomains else [{"Field": "Subdomains", "Value": "No subdomains found"}]

        except requests.exceptions.Timeout:
            return [{"Field": "Error", "Value": "crt.sh is taking too long to respond. Try again later."}]

        except requests.exceptions.RequestException as e:
            return [{"Field": "Error", "Value": f"Failed to fetch subdomains"}]

    def perform_whois_lookup(self, domain):
        """Perform WHOIS lookup and return structured data."""

        # Detect OS to adjust whois command (Windows needs `whois.exe`)
        whois_cmd = "whois" if platform.system() != "Windows" else "whois.exe"

        try:
            result = subprocess.run(
                [whois_cmd, domain],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30
            )

            if result.returncode != 0 or not result.stdout.strip():
                return [{"Field": "Error", "Value": "WHOIS lookup failed or returned no data"}]

            return self.parse_whois_output(result.stdout)

        except subprocess.TimeoutExpired:
            return [{"Field": "Error", "Value": "WHOIS lookup timed out"}]

        except FileNotFoundError:
            return [{"Field": "Error", "Value": "WHOIS command not found. Install 'whois' to use this feature"}]

        except Exception as e:
            return [{"Field": "Error", "Value": f"Unexpected error occurred"}]

    def parse_whois_output(self, output):
        """Parse WHOIS output into a structured table-friendly format."""

        fields = {
            "Domain Name": "Domain",
            "Registrar": "Registrar",
            "Creation Date": "Created On",
            "Expiration Date": "Expires On",
            "Updated Date": "Updated On",
            "Name Server": "Name Servers",
            "Registrant Organization": "Registrant",
            "Registrant Country": "Country"
        }

        parsed_data = []

        for key, label in fields.items():
            matches = re.findall(f"{key}: (.+)", output)

            # Preserves order & removes duplicates
            unique_values = list(dict.fromkeys(matches))
            if unique_values:
                parsed_data.append(
                    {"Field": label, "Value": ", ".join(unique_values)})

        return parsed_data if parsed_data else [{"Field": "WHOIS Data", "Value": "No structured data found"}]

    def resolve_to_ip(self, domain):
        """Resolve a domain to its IP address."""
        try:
            return socket.gethostbyname(domain)
        except socket.gaierror:
            return None

    def get_dmarc_record(self, domain):
        """Fetch DMARC record for a given domain."""
        dmarc_domain = f"_dmarc.{domain}"  # DMARC policy is stored under _dmarc.domain.com

        try:
            answers = dns.resolver.resolve(dmarc_domain, 'TXT')
            dmarc_records = [rdata.to_text().strip('"') for rdata in answers]

            return [{"Field": "DMARC Record", "Value": record} for record in dmarc_records]

        except Exception as e:
            return [{"Field": "Error", "Value": f"DMARC record not found"}]

    def get_ssl_chain(self, domain):
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert_chain = ssock.getpeercert(True)
                    certs = ssock.getpeercert()
                    cert = ssl.DER_cert_to_PEM_cert(cert_chain)
                    return cert, certs
        except (ssl.SSLError, socket.error, socket.timeout) as e:
            return None, None

    def analyze_certificate(self, cert_data):
        analysis = {
            "Subject": cert_data.get("subject", []),
            "Valid From": datetime.strptime(cert_data["notBefore"], "%b %d %H:%M:%S %Y %Z") if "notBefore" in cert_data else "N/A",
            "Valid Until": datetime.strptime(cert_data["notAfter"], "%b %d %H:%M:%S %Y %Z") if "notAfter" in cert_data else "N/A"
        }

        validity_period = (analysis["Valid Until"] - analysis["Valid From"]
                           ).days if analysis["Valid Until"] != "N/A" and analysis["Valid From"] != "N/A" else "N/A"
        days_left = (analysis["Valid Until"] - datetime.utcnow()
                     ).days if analysis["Valid Until"] != "N/A" else "N/A"
        analysis.update(
            {"Validity Period (Days)": validity_period, "Days Until Expiry": days_left})

        analysis.update({
            "Issuer": cert_data.get("issuer", []),
            "Serial Number": cert_data.get("serialNumber", "N/A"),
            "Version": cert_data.get("version", "N/A"),
            "Signature Algorithm": cert_data.get("signatureAlgorithm", "N/A")
        })
        return analysis

    def get_ssl_chain_details(self, domain):
        """Get SSL Certificate Chain & Analysis in a Table-Friendly Format."""
        cert_pem, cert_data = self.get_ssl_chain(domain)

        if cert_data:
            ssl_analysis = self.analyze_certificate(cert_data)

            # Format data for table representation
            formatted_results = [
                {"Field": "Subject", "Value": ", ".join(
                    [entry[0][1] for entry in ssl_analysis["Subject"]])},
                {"Field": "Validity Period (Days)", "Value": str(
                    ssl_analysis["Validity Period (Days)"])},
                {"Field": "Days Until Expiry", "Value": str(
                    ssl_analysis["Days Until Expiry"])},
                {"Field": "Issuer", "Value": ", ".join(
                    [entry[0][1] for entry in ssl_analysis["Issuer"]])},
                {"Field": "Valid From", "Value": ssl_analysis["Valid From"].strftime(
                    "%Y-%m-%d %H:%M:%S")},
                {"Field": "Valid Until", "Value": ssl_analysis["Valid Until"].strftime(
                    "%Y-%m-%d %H:%M:%S")},
                {"Field": "Serial Number",
                    "Value": ssl_analysis["Serial Number"]},
                {"Field": "Version", "Value": str(ssl_analysis["Version"])},
                {"Field": "Signature Algorithm",
                    "Value": ssl_analysis["Signature Algorithm"]}
            ]
            return formatted_results
        return [{"Field": "SSL Certificate", "Value": "No data available"}]

    def fetch_ssl_labs_report(self, domain, use_cache=True):
        try:
            base_url = "https://api.ssllabs.com/api/v3/analyze"
            params = {
                'host': domain,
                'fromCache': 'on' if use_cache else 'off',
                'all': 'done'
            }
            response = requests.get(base_url, params=params,
                                    timeout=20)
            if response.status_code == 200:
                data = response.json()
                status = data.get('status')
                if status == 'READY':
                    return data
                elif status in ['DNS', 'IN_PROGRESS', 'RUNNING']:
                    # Poll until the analysis is ready
                    while status != 'READY':
                        time.sleep(5)
                        response = requests.get(
                            base_url, params=params, timeout=20)
                        data = response.json()
                        status = data.get('status')
                    return data
                else:
                    return None
            else:
                return None
        except requests.RequestException as e:
            return None

    def fetch_ssl_labs_report_table(self, domain, use_cache=True):
        """Fetch SSL Labs report and format the output for table representation."""
        data = self.fetch_ssl_labs_report(domain, use_cache)
        if not data:
            return [{"Field": "SSL Labs Report", "Value": "Failed to fetch data"}]

        results = []

        # Extract key data points for structured display
        results.append(
            {"Field": "Status", "Value": data.get("status", "Unknown")})
        results.append({"Field": "Grade", "Value": data.get(
            "endpoints", [{}])[0].get("grade", "N/A")})
        results.append({"Field": "Server", "Value": data.get(
            "endpoints", [{}])[0].get("serverName", "N/A")})
        results.append({"Field": "IP Address", "Value": data.get(
            "endpoints", [{}])[0].get("ipAddress", "N/A")})
        results.append({"Field": "Has Warnings?", "Value": str(
            data.get("endpoints", [{}])[0].get("hasWarnings", "N/A"))})
        results.append(
            {"Field": "Is Public?", "Value": str(data.get("isPublic", "N/A"))})
        results.append({"Field": "Protocols", "Value": ", ".join(
            [proto.get("name", "N/A") for proto in data.get("protocols", [])])})
        results.append({"Field": "SSL/TLS Renegotiation", "Value": str(
            data.get("endpoints", [{}])[0].get("renegSupport", "N/A"))})

        return results

    def detect_waf(self, domain):
        """
        Detect if a website is using a Web Application Firewall (WAF).
        Checks HTTP headers and responses for known WAF indicators.
        """
        urls = [f"https://{domain}", f"https://www.{domain}"]
        waf_signatures = {
            "Cloudflare": ["cloudflare", "CF-RAY", "CF-Cache-Status"],
            "Sucuri": ["sucuri", "X-Sucuri-ID", "X-Sucuri-Cache"],
            "Akamai": ["akamai", "AkamaiNetStorage", "AkamaiGHost"],
            "Imperva": ["imperva", "incapsula"],
            "F5 Big-IP": ["big-ip", "f5 big-ip", "volt-adc"],
            "Alibaba": ["Tengine/Aserver", "Tengine", "EagleEye-TraceId"],
            "StackPath": ["stackpath"],
            "Barracuda": ["barracuda", "X-BARRACUDA", "X-Barracuda-Cache"],
            "AWS WAF": ["x-amzn-waf-action", "AWSWAF", "waf"],
            "AWS Shield": ["aws-shield", "AWSShield"],
            "AWS CloudFront": ["x-amz-cf-id", "x-amz-cf-pop", "cloudfront"],
            "Fortinet FortiWeb": ["fortiweb", "FortiGate", "FortiWeb-Cache"],
            "Microsoft Azure": ["x-azure-ref", "x-msedge-ref", "x-msedge-cache"],
            "ModSecurity": ["mod_security", "modsec", "mod_security_version"],
            "Radware": ["radware", "Radware Bot Manager", "Radware Bot Manager"],
            "Cloudbric": ["cloudbric", "X-Cloudbric-ID", "X-Cloudbric-Cache"]
        }

        results = []

        for url in urls:
            try:
                response = requests.get(url, timeout=5, verify=False)
                headers = response.headers

                # Find the first matching WAF and stop checking further
                detected_waf = None
                for waf, signatures in waf_signatures.items():
                    if detected_waf:
                        break  # Stop checking once a WAF is detected
                    for sig in signatures:
                        if any(sig in str(value).lower() for key, value in headers.items()):
                            detected_waf = waf
                            break  # Stop checking further WAFs for this URL

                if detected_waf:
                    results.append(
                        {"Field": f"WAF Detected for {url}", "Value": detected_waf})
                else:
                    results.append({"Field": f"WAF Detected for {url}",
                                   "Value": "No WAF found"})

            except Exception as e:
                results.append({
                    "Field": "Error", "URL": url,
                    "Value": f"Unable to find WAF"
                })

        return results

    def check_robots_txt(self, domain):
        robots_url_path = f"https://{domain}/robots.txt"

        try:
            results = []
            response = requests.get(robots_url_path, timeout=5)
            if response.status_code == 200:
                robots_content = response.text.strip()
                lines = robots_content.split("\n")

                disallow_entries = [
                    line.split(": ", 1)[1] for line in lines if line.startswith("Disallow:")
                ]
                for entry in disallow_entries:
                    results.append(
                        {"Field": "Disallow", "Value": f"{entry}"}
                    )
                return results
            else:
                return [{"Field": "Not Found", "Value": f"{response.status_code}"}]

        except Exception as e:
            return [{"Field": "Error", "Value": f"Unable to fetch robots.txt"}]

    def check_security_txt(self, domain):
        security_url_path = f"https://{domain}/.well-known/security.txt"

        try:
            results = []
            response = requests.get(security_url_path, timeout=5)
            if response.status_code == 200:
                security_content = response.text.strip()
                lines = security_content.split("\n")

                for line in lines:
                    if ": " in line:  # Ensuring valid key-value format
                        key, value = line.split(": ", 1)
                        results.append({"Field": key, "Value": value})

                return results
            else:
                return [{"Field": "Not Found", "Value": f"{response.status_code}"}]

        except Exception as e:
            return [{"Field": "Error", "Value": f"Unable to fetch security.txt"}]

    def get_ip_info_from_a_record(self, domain):
        """
        Retrieve IP information based on the domain's A record's IP.
        Returns a formatted list suitable for display in a table.
        """
        try:
            # Resolve the domain to its A record IP
            ip = self.resolve_to_ip(domain)
            if not ip:
                return [{"Field": "Error", "Value": "Could not resolve domain to an IP"}]

            # Fetch IP information using IP-API
            url = f"http://ip-api.com/json/{ip}"
            response = requests.get(url, timeout=10)
            response.raise_for_status()
            data = response.json()

            # If query fails
            if data.get("status") != "success":
                return [{"Field": "Error", "Value": f"IP lookup failed: {data.get('message', 'Unknown error')}"}]

            # Format response for table display
            return [
                {"Field": "IP Address", "Value": data.get("query", "N/A")},
                {"Field": "Country", "Value": data.get("country", "N/A")},
                {"Field": "Region", "Value": data.get("regionName", "N/A")},
                {"Field": "City", "Value": data.get("city", "N/A")},
                {"Field": "ISP", "Value": data.get("isp", "N/A")},
                {"Field": "Organization", "Value": data.get("org", "N/A")},
                {"Field": "ASN", "Value": data.get("as", "N/A")},
            ]

        except requests.RequestException as e:
            return [{"Field": "Error", "Value": f"Request failed"}]

    def get_ip_info_from_www_record(self, domain):
        """
        Retrieve IP information based on the domain's A record's IP.
        Returns a formatted list suitable for display in a table.
        """
        try:
            new_domain = f"www.{domain}"
            # Resolve the domain to its www record IP
            ip = self.resolve_to_ip(new_domain)
            if not ip:
                return [{"Field": "Error", "Value": "Could not resolve domain to an IP"}]

            # Fetch IP information using IP-API
            url = f"http://ip-api.com/json/{ip}"
            response = requests.get(url, timeout=10)
            response.raise_for_status()
            data = response.json()

            # If query fails
            if data.get("status") != "success":
                return [{"Field": "Error", "Value": f"IP lookup failed: {data.get('message', 'Unknown error')}"}]

            # Format response for table display
            return [
                {"Field": "IP Address", "Value": data.get("query", "N/A")},
                {"Field": "Country", "Value": data.get("country", "N/A")},
                {"Field": "Region", "Value": data.get("regionName", "N/A")},
                {"Field": "City", "Value": data.get("city", "N/A")},
                {"Field": "ISP", "Value": data.get("isp", "N/A")},
                {"Field": "Organization", "Value": data.get("org", "N/A")},
                {"Field": "ASN", "Value": data.get("as", "N/A")},
            ]

        except requests.RequestException as e:
            return [{"Field": "Error", "Value": f"Request failed"}]

    def get_txt_records(self, domain):
        """
        Retrieve TXT records for a given domain.
        Returns a formatted list suitable for display in a table.
        """
        try:
            answers = dns.resolver.resolve(domain, 'TXT')
            txt_records = [", ".join(s.decode("utf-8")
                                     for s in rdata.strings) for rdata in answers]
            return [{"Field": "TXT Records", "Value": record} for record in txt_records]
        except dns.resolver.NoAnswer:
            return [{"Field": "TXT Records", "Value": "No TXT records found"}]
        except dns.resolver.NXDOMAIN:
            return [{"Field": "Error", "Value": f"Domain {domain} does not exist"}]
        except dns.exception.DNSException as e:
            return [{"Field": "Error", "Value": f"Error retrieving TXT records: {e}"}]

    def detect_cms(self, domain):
        """
        Detect the CMS (Content Management System) used by the website.
        Returns a list of CMS details if detected, otherwise 'Unknown'.
        """
        results = []
        try:
            url = f"https://whatcms.org/API/Tech?key={conf.API_KEYS["WHATCMS_API_KEY"]}&url={domain}"
            response = requests.get(url, timeout=10)

            if response.status_code == 200:
                data = response.json()

                if data.get("result", {}).get("code") == 200:
                    cms_results = data.get("results", [])
                    if cms_results:
                        results.append(
                            {
                                "Field": "CMS Detected",
                                "Value": ", ".join([cms.get("name", "Unknown") for cms in cms_results])
                            }
                        )
                        return results
                    else:
                        return [{"Field": "CMS Detected", "Value": "Unknown"}]
                else:
                    return [{"Field": "Error", "Value": data.get("result", {}).get("msg", "Unknown error")}]
            else:
                return [{"Field": "Error", "Value": f"HTTP {response.status_code}"}]

        except requests.RequestException as e:
            return [{"Field": "Error", "Value": f"Request failed: {e}"}]

    def get_spf_record(self, domain):
        """
        Retrieve the SPF record for a given domain.
        Returns the SPF record value if found, otherwise an error message.
        """
        try:
            answers = dns.resolver.resolve(domain, 'TXT')
            for rdata in answers:
                for txt_string in rdata.strings:
                    if txt_string.decode("utf-8").startswith("v=spf1"):
                        return [{"Field": "SPF Record", "Value": txt_string.decode("utf-8")}]
            return [{"Field": "SPF Record", "Value": "No SPF record found"}]
        except dns.resolver.NoAnswer:
            return [{"Field": "SPF Record", "Value": "No TXT records found"}]
        except dns.resolver.NXDOMAIN:
            return [{"Field": "Error", "Value": f"Domain does not exist"}]
        except dns.exception.DNSException as e:
            return [{"Field": "Error", "Value": f"Error retrieving SPF record"}]

    def analyze_security_headers(self, domain):
        """
        Analyze security-related HTTP headers for the given domain.
        Returns a list of headers with ✅ if set, ❌ if not.
        """
        headers_to_check = [
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy"
        ]
        url = f"https://{domain}"
        try:
            response = requests.get(url, timeout=5, verify=False)
            found_headers = {
                h: "✅" if h in response.headers else "❌" for h in headers_to_check}
            return [{"Field": header, "Value": found_headers[header]} for header in headers_to_check]
        except requests.RequestException:
            return [{"Field": "Error", "Value": "Failed to fetch headers"}]

    def get_iphistory_info(self, domain):
        """
        Fetches IP history for a given domain from ViewDNS.
        Returns a list of dictionaries containing IP information.
        """
        try:
            dic = SecurityTrailsObj.get_history_dns(domain, "a")
            dic = json.loads(dic)
            ip_history = []
            for record in dic.get("records", []):
                first_seen = record.get("first_seen")
                last_seen = record.get("last_seen")
                organisation = record.get("organizations", [""])[0]
                record_type = record.get("type")
                for ip_entry in record.get("values", []):
                    ip_history.append({
                        "first_seen": first_seen,
                        "last_seen": last_seen,
                        "organisation": organisation,
                        "type": record_type,
                        "ip": ip_entry.get("ip")
                    })
            return ip_history
        except Exception as e:
            return [{"Field": "Error", "Value": f"Failed to fetch IP history"}]

    def dkim_checker(self, domain):
        results = []
        for selector in conf.selectors:
            fqdn = f"{selector}._domainkey.{domain}"
            try:
                answers = dns.resolver.resolve(fqdn, "TXT")
                for rdata in answers:
                    value = rdata.to_text()

                results.append({
                    "Field": selector,
                    "Value": value
                })

            except Exception as e:
                pass
                # return [{"Field":"Error", "Value": f"[!] Unexpected error for {fqdn}: {e}"}]
        return results

    def get_threat_intel_links(self, domain):
        """
        Fetch threat intelligence links for the given domain.
        Returns a list of dictionaries containing the source and URL.
        """
        results = []
        try:
            results.append({
                "Service": "Virus Total",
                "Links": f"https://www.virustotal.com/gui/domain/{str(domain)}"
            })
            results.append({
                "Service": "CISCO Talos",
                "Links": f"https://talosintelligence.com/reputation_center/lookup?search={str(domain)}"
            })
            results.append({
                "Service": "Email Health",
                "Links": f"https://mxtoolbox.com/emailhealth/{str(domain)}/"
            })
            results.append({
                "Service": "SSL Lab Test",
                "Links": f"https://www.ssllabs.com/ssltest/analyze.html?d={str(domain)}"
            })
            results.append({
                "Service": "Censys",
                "Links": f"https://search.censys.io/search?resource=hosts&sort=RELEVANCE&per_page=25&virtual_hosts=EXCLUDE&q={str(domain)}"
            })
            results.append({
                "Service": "URLVoid",
                "Links": f"https://www.urlvoid.com/scan/{str(domain)}/"
            })
            return results
        except Exception as e:
            return [{"Field": "Error", "Value": f"Request failed: {e}"}]

    def check_other_tlds(self, domain):
        """
        Check for the existence of the domain across various TLDs.
        Returns a list of dictionaries containing the TLD and its status.
        """
        tlds = conf.tlds
        results = []
        sld = domain.split('.')[0]  # Get the second-level domain (SLD)
        try:
            for tld in tlds:
                full_domain = f"{sld}.{tld}"
                try:
                    ip = self.resolve_to_ip(full_domain)
                    if ip:
                        self.other_tls.append(full_domain)
                        results.append({
                            "domain_name": full_domain,
                            "Status": "Exists",
                            "IP": ip
                        })
                except Exception as e:
                    pass

            return results if results else [{"Field": "No TLDs found", "Value": "No domains resolved"}]
        except Exception as e:
            return [{"Field": "Error", "Value": f"Unable to check TLDs"}]

    def check_ptr_record(self, domain):
        """        
        Check the PTR record for the given domain using system nslookup.
        Works for both Windows and Linux.
        Returns a formatted list suitable for display in a table.
        """
        ip = self.resolve_to_ip(domain)
        if not ip:
            return [{"Field": "Error", "Value": "Could not resolve domain to an IP"}]

        try:
            system_os = platform.system().lower()

            if system_os == "windows":
                # Windows: use nslookup
                result = subprocess.run(
                    ["nslookup", "-q=ptr", ip],
                    capture_output=True,
                    text=True
                )
            else:
                # Linux/macOS: use dig if available, else nslookup
                try:
                    result = subprocess.run(
                        ["dig", "+short", "-x", ip],
                        capture_output=True,
                        text=True
                    )
                except FileNotFoundError:
                    result = subprocess.run(
                        ["nslookup", ip],
                        capture_output=True,
                        text=True
                    )

            output = result.stdout.strip()

            # Parse hostname from command output
            hostname = None
            if system_os == "windows":
                # Look for "name = " in nslookup output
                for line in output.splitlines():
                    if "name =" in line.lower():
                        hostname = line.split("=", 1)[-1].strip()
                        break
            else:
                # dig outputs just the PTR if found
                if output:
                    hostname = output.splitlines()[0].strip()
                else:
                    # fallback parse for nslookup output
                    for line in output.splitlines():
                        if "name =" in line.lower():
                            hostname = line.split("=", 1)[-1].strip()
                            break

            if hostname:
                return [{"Field": "PTR Record", "Value": hostname}]
            else:
                return [{"Field": "PTR Record", "Value": "No PTR record found"}]

        except Exception as e:
            return [{"Field": "Error", "Value": f"Error retrieving PTR record: {e}"}]

    def check_zone_transfer(self, domain):
        """
        Check if a DNS zone transfer is possible for the given domain.
        Returns a list of dictionaries containing the DNS server and its status.
        """
        try:
            url = f"https://api.hackertarget.com/zonetransfer/?q={domain}"
            response = requests.get(url, timeout=10)
            if response.status_code == 200:
                data = response.text.strip().splitlines()
                if "; Transfer failed." in data:
                    return [{"Field": "Zone Transfer", "Value": "Zone transfer not allowed"}]
                else:
                    return [{"Field": "Zone Transfer", "Value": line} for line in data if line]
        except Exception as e:
            return [{"Field": "Error", "Value": f"Failed to check zone transfer"}]

    def check_cname_record(self, domain):
        """
        Check the CNAME record for the given domain.
        Returns a formatted list suitable for display in a table.
        """
        try:
            answers = dns.resolver.resolve(domain, 'CNAME')
            cname_records = [rdata.to_text() for rdata in answers]
            return [{"Field": "CNAME Record", "Value": record} for record in cname_records]
        except dns.resolver.NoAnswer:
            return [{"Field": "CNAME Record", "Value": "No CNAME records found"}]
        except dns.resolver.NXDOMAIN:
            return [{"Field": "Error", "Value": f"Domain {domain} does not exist"}]
        except dns.exception.DNSException as e:
            return [{"Field": "Error", "Value": f"Error retrieving CNAME records: {e}"}]

    def check_subdomain_takeover(self, domain):
        """
        Check for potential subdomain takeover vulnerabilities.
        Returns a list of dictionaries containing the subdomain and its status.
        """

        results = []

        for subdomain in self.subdomains_global:
            url = f"http://{subdomain}"
            status = "No issues detected"
            try:
                # Fetch once per subdomain
                response = requests.get(url, timeout=5)
                body = response.text

                # Check against all services
                for service, indicators in conf.services.items():
                    for _, pattern in indicators.items():
                        if re.search(pattern, body, re.IGNORECASE):
                            status = f"Potential takeover detected - Service: ({service})"
                            break
                    if "Potential takeover" in status:
                        break

            except requests.RequestException:
                status = "Unreachable"

            results.append({
                "Field": subdomain,
                "Value": status
            })

        # If no subdomains at all
        if not results:
            results.append({
                "Field": "Subdomain Takeover",
                "Value": "No issues detected"
            })

        return results

    def check_subdomain_cnames(self, domain):
        """
        Check CNAME records for all discovered subdomains.
        Returns a list of dictionaries containing the subdomain and its CNAME record.
        """

        results = []

        for subdomain in self.subdomains_global:
            try:
                answers = dns.resolver.resolve(subdomain, 'CNAME')
                cname_records = [rdata.to_text() for rdata in answers]
                cname_value = ", ".join(
                    cname_records) if cname_records else "No CNAME record"
            except dns.resolver.NoAnswer:
                cname_value = "No CNAME record"
            except dns.resolver.NXDOMAIN:
                cname_value = "Domain does not exist"
            except dns.exception.DNSException as e:
                cname_value = f"Error retrieving CNAME"

            results.append({
                "Field": subdomain,
                "Value": cname_value
            })

        # If no subdomains at all
        if not results:
            results.append({
                "Field": "Subdomain CNAMEs",
                "Value": "No subdomains found"
            })

        return results

    def query_mx(self, domain, timeout=5.0):
        try:
            answers = dns.resolver.resolve(domain, "MX", lifetime=timeout)
            mx_hosts = []
            for r in answers:
                # r.exchange is a Name object; convert to text and strip trailing dot
                mx = str(r.exchange).rstrip(".").lower()
                mx_hosts.append(mx)
            return mx_hosts
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            return []
        except dns.exception.Timeout:
            return []

    def query_txt(self, domain, timeout=5.0):
        try:
            answers = dns.resolver.resolve(domain, "TXT", lifetime=timeout)
            txts = []
            for r in answers:
                # r.strings may be bytes chunks; join them
                if hasattr(r, 'strings'):
                    parts = []
                    for chunk in r.strings:
                        try:
                            parts.append(chunk.decode())
                        except Exception:
                            parts.append(str(chunk))
                    txts.append("".join(parts))
                else:
                    txts.append(str(r.to_text().strip('"')))
            return txts
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            return []
        except dns.exception.Timeout:
            return []

    def match_provider_by_mx(self, mx_hosts):
        matches = []
        for mx in mx_hosts:
            for entry in conf.MX_PROVIDER_PATTERNS:
                for pattern in entry["patterns"]:
                    # use fnmatch for supporting wildcards like inbound-smtp.*.amazonaws.com
                    if fnmatch.fnmatch(mx, pattern.lower()):
                        matches.append(
                            {"Field": "Email Provider", "Value": entry["provider"]})
        return matches

    def match_provider_by_spf(self, txt_records):
        matches = []
        for txt in txt_records:
            txt_lower = txt.lower()
            if "v=spf1" not in txt_lower:
                continue
            for entry in conf.MX_PROVIDER_PATTERNS:
                for indicator in entry.get("spf_indicatodrs", []):
                    if indicator.lower() in txt_lower:
                        matches.append(
                            {"Field": "Email Provider", "Value": entry["provider"]})
        return matches

    def detect_email_provider(self, domain):
        """
        Returns a dict with keys:
        - provider: string or None
        - confidence: "high"|"medium"|"low"|None
        - evidence: list of strings
        - message: final human-friendly message
        """
        domain = domain.strip().lower().rstrip(".")
        result = []

        mx_hosts = self.query_mx(domain)
        txts = self.query_txt(domain)

        # Try MX based matching (high confidence)
        mx_matches = self.match_provider_by_mx(mx_hosts)
        if mx_matches:
            # pick the most common provider in matches (if multiple MX hosts point to same provider)
            provider_counts = {}
            for m in mx_matches:
                provider_counts[m["Value"]] = provider_counts.get(
                    m["Value"], 0) + 1
            # get provider with highest count
            chosen_provider = max(provider_counts.items(),
                                  key=lambda kv: kv[1])[0]
            result.append({"Field": "Email Provider",
                          "Value": chosen_provider})
            return result

        # Try SPF-based matching (medium confidence)
        spf_matches = self.match_provider_by_spf(txts)
        if spf_matches:
            provider_counts = {}
            for m in spf_matches:
                provider_counts[m["Value"]] = provider_counts.get(
                    m["Value"], 0) + 1
            chosen_provider = max(provider_counts.items(),
                                  key=lambda kv: kv[1])[0]
            result.append({"Field": "Email Provider",
                          "Value": chosen_provider})
            return result

        # If we got nothing useful:
        result.append(
            {"Field": "Email Provider", "Value": "Domain may not be used for email"}
        )
        return result

    def check_different_directories(self, domain):
        """ 
        Check for common directories on the given domain.
        """
        results = []
        for dir in conf.directories_to_scan:
            url = f"https://{domain}{dir}"
            try:
                response = requests.get(url, timeout=5)
                if response.status_code == 200:
                    results.append(
                        {"Directory": dir, "Value": "Exists", "Status_Code": str(response.status_code)})
                elif response.status_code == 403:
                    results.append(
                        {"Directory": dir, "Value": "Forbidden", "Status_Code": str(response.status_code)})
                else:
                    continue
            except requests.RequestException:
                results.append(
                    {"Directory": dir, "Value": "Error", "Status_Code": "N/A"})
        return results
