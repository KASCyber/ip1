import requests
import urllib3

# Disable the InsecureRequestWarning
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class WordpressTesting:
    """
    A class for testing basic connectivity and functionality of a WordPress site.
    """

    def is_site_online(self, domain: str) -> bool:
        """
        Check if the WordPress site is online.
        Returns True if status code is 200, else False.
        """
        base_url = f"https://{domain}"

        try:
            response = requests.get(base_url,verify=False, timeout=20)
            return [{'Field': 'Is site online?', 'Value': response.status_code == 200}]
        except Exception as e:
            return [{'Field': 'Is site online?', 'Value': False, 'Error': str(e)}]

    def get_wp_version(self, domain):
        """
        Attempt to retrieve the WordPress version from the site's meta tags.
        Returns the version string if found, else None.
        """
        base_url = f"https://{domain}"
        wp_url = "https://api.wordpress.org/core/version-check/1.7/"
        try:
            response = requests.get(base_url, verify=False, timeout=10)
            wp_response = requests.get(wp_url, verify=False, timeout=10)
            if wp_response.status_code == 200:
                data = wp_response.json()
                wp_version = data.get('offers', [{}])[0].get('current')

            if response.status_code == 200:
                for line in response.text.splitlines():
                    if 'name="generator"' in line and 'WordPress' in line:
                        # Example: <meta name="generator" content="WordPress 6.2.2" />
                        start = line.find('WordPress')
                        if start != -1:
                            version = line[start:].split('"')[0].replace('WordPress', '').strip()
                            return [
                                {'Field': 'Your version', 'Value': version},
                                {'Field': 'WP Current version', 'Value': wp_version}
                            ]
                    else:
                        new_base_url = f"www.{domain}"
                        try:
                            response = requests.get(new_base_url, verify=False, timeout=10)
                            if response.status_code == 200:
                                for line in response.text.splitlines():
                                    if 'name="generator"' in line and 'WordPress' in line:
                                        start = line.find('WordPress')
                                        if start != -1:
                                            version = line[start:].split(
                                                '"')[0].replace('WordPress', '').strip()
                                            return [{'Field': 'version', 'Value': version}]
                        except requests.RequestException:
                            pass
            return [{'Field': 'version', 'Value': "Unknown"}]
        except requests.RequestException:
            return [{'Field': 'version', 'Value': "Unknown"}]

    def get_xmlrpc_methods(self, domain: str) -> str:
        """
        Construct the XML-RPC URL for the WordPress site.
        """
        not_allowed_methods = [
            "system.multicall", "pingback.extensions.getPingbacks", "pingback.ping",
        ]
        xmlrpc_url = f"https://{domain}/xmlrpc.php"
        try:
            headers = {'Content-Type': 'text/xml'}
            payload = """<?xml version="1.0"?>
                <methodCall>
                <methodName>system.listMethods</methodName>
                </methodCall>
                """
            response = requests.post(xmlrpc_url, data=payload, headers=headers, verify=False, timeout=10)
            if response.status_code == 200 and "<methodResponse>" in response.text:
                import xml.etree.ElementTree as ET
                xml_content = response.text.lstrip()
                root = ET.fromstring(xml_content)
                methods = []
                for value in root.findall(".//string"):
                    methods.append(value.text)

                # Filter out dangerous methods like 'pingback.ping'
                allowed_methods = [m for m in methods if m in not_allowed_methods]
                results = [{'Field': 'Total XML-RPC Methods', 'Value': len(methods)}]
                for methods in allowed_methods:
                    results.append({'Field': 'Allowed XML-RPC Methods', 'Value': methods})
                return results
            else:
                return [{'Field': 'XML-RPC Methods', 'Value': "Error fetching methods"}]
        except requests.RequestException:
            return [{'Field': 'XML-RPC Methods', 'Value': "Error fetching methods"}]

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
            found_headers = {h: "✅" if h in response.headers else "❌" for h in headers_to_check}
            return [{"Field": header, "Value": found_headers[header]} for header in headers_to_check]
        except requests.RequestException:
            return [{"Field": "Error", "Value": "Failed to fetch headers"}]

    def enumerate_users(self, domain: str):
        """
        Enumerate WordPress users by querying the /wp-json/wp/v2/users endpoint.
        Returns a list of usernames found.
        """
        api_url = f"https://{domain}/wp-json/wp/v2/users"
        try:
            response = requests.get(api_url, timeout=5, verify=False)
            if response.status_code == 200:
                users = response.json()
                usernames = [user.get('name') for user in users if 'name' in user]
                return [{'Field': 'Usernames', 'Value': usernames}]
            else:
                return [{'Field': 'Usernames', 'Value': 'No users found or access denied'}]
        except requests.RequestException:
            return [{'Field': 'Usernames', 'Value': 'Error fetching users'}]

    def enumerate_users_with_author_query(self, domain: str):
        """
        Enumerate WordPress users by querying the /?author= endpoint.
        Returns a list of usernames found.
        """
        usernames = set()

        for i in range(1, 10):
            url = f"https://{domain}/?author={i}"
            try:
                response = requests.get(url, timeout=30, verify=False, allow_redirects=True)
                result = response.url
                if response.url != url:
                    if response.status_code == 404:
                        continue
                    find_username = result.rfind("author/")
                    if find_username != -1:
                        username = result[find_username + 7:]
                        usernames.add(username)

                return [{'Field': 'Username', 'Value': user} for user in usernames]
            
            except Exception as e:
                return [{'Field': 'Username', 'Value': "Usernames not found", 'Error': str(e)}]

    def Exposed_folders(self, domain: str):
        """
        Check for exposed folders in the WordPress installation.
        Returns a list of exposed folders if found.
        """
        exposed_folders = []
        base_url = f"https://{domain}/"

        try:
            response = requests.get(base_url, timeout=5, verify=False)
            if response.status_code == 200:
                # Check for common exposed folders
                common_folders = ['wp-admin', 'wp-content', 'wp-includes', 'wp-json/wp/v2/users', 'wp-content/plugins']
                for folder in common_folders:
                    folder_url = f"{base_url}{folder}/"
                    folder_response = requests.get(folder_url, timeout=5, verify=False)
                    if folder_response.status_code == 200:
                        exposed_folders.append(folder)

                return [{'Field': 'Folders/files', 'Value': folders} for folders in exposed_folders]
            else:
                return [{'Field': 'Exposed Folders', 'Value': 'No exposed folders found'}]
        except requests.RequestException:
            return [{'Field': 'Exposed Folders', 'Value': 'Error checking for exposed folders'}]