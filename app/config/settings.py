class Config:
    """
    Configuration class for Argus settings.
    This class contains default settings and API keys for the Argus application.
    """
    # Default timeout for network requests (in seconds)
    DEFAULT_TIMEOUT = 10
    SQLALCHEMY_DATABASE_URI = 'sqlite:///domain_scans.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    DEBUG = False
    # HTTP Headers for Modules that Require Requests
    HEADERS = {
        "User-Agent": "Argus/1.0",
        "Accept-Language": "en-US,en;q=0.9"
    }

    # API Keys for third-party services (add your own keys)
    API_KEYS = {
        # API key for VirusTotal
        "VIRUSTOTAL_API_KEY": "YOUR_VIRUS_TOTAL_API_KEY",
        "SHODAN_API_KEY": "YOUR_SHODAN_API_KEY",         # API key for Shodan
        "GOOGLE_API_KEY": "YOUR_GOOGLE_PageSpeed_Insights_API_KEY",     # API key for Google
        "CENSYS_API_ID": "YOUR_CENSYS_API_ID",           # API ID for Censys
        "CENSYS_API_SECRET": "YOUR_CENSYS_API_SECRET",    # API Secret for Censys
        "SECURITY_TRAILS_API_KEY": "YOUR_SECURITY_TRAILS_API_KEY",
        "WHATCMS_API_KEY": "YOUR_WHATCMS_API_KEY"
    }

    selectors = [
        "selector1", "selector2", "google", "default", "dkim", "k1", "smtp", "s1024", "s2048", "dkim1", "dkim2", "mail", "mx", "mx1", "zmail", "sender"
    ]

    tlds = [
        "com", "org", "net", "info", "biz", "co", "io", "ai", "app", "dev", "me", "tv", "fm", "gg", "xyz", "edu", "gov", "mil", "us", "uk", "ca", "de", "fr", "au", "in", "jp", "cn", "ru", "br", "to", "ly", "vc", "ws", "sh", "tech", "online", "site", "store", "media", "blog", "design", "art", "health", "cloud", "space", "fun"
    ]

    services = {
        "AWS/S3": {"error": r"The specified bucket does not exist"},
        "BitBucket": {"error": r"Repository not found"},
        "Github": {
            "error": r"There isn\\\'t a Github Pages site here\.|a Github Pages site here"
        },
        "Shopify": {"error": r"Sorry\, this (shop|store) is currently unavailable\."},
        "Fastly": {"error": r"Fastly error\: unknown domain\:"},
        "Ghost": {
            "error": r"The thing you were looking for is no longer here\, or never was"
        },
        "Heroku": {
            "error": r"no-such-app.html|<title>no such app</title>|herokucdn.com/error-pages/no-such-app.html|No such app"
        },
        "Pantheon": {
            "error": r"The gods are wise, but do not know of the site which you seek|404 error unknown site"
        },
        "Tumbler": {
            "error": r"Whatever you were looking for doesn\\\'t currently exist at this address."
        },
        "Wordpress": {"error": r"Do you want to register"},
        "TeamWork": {"error": r"Oops - We didn\'t find your site."},
        "Helpjuice": {"error": r"We could not find what you\'re looking for."},
        "Helpscout": {"error": r"No settings were found for this company:"},
        "Cargo": {"error": r"<title>404 &mdash; File not found</title>"},
        "Uservoice": {"error": r"This UserVoice subdomain is currently available"},
        "Surge.sh": {"error": r"project not found"},
        "Intercom": {
            "error": r"This page is reserved for artistic dogs\.|Uh oh\. That page doesn\'t exist</h1>"
        },
        "Webflow": {
            "error": r"<p class=\"description\">The page you are looking for doesn\'t exist or has been \
                moved.</p>\|The page you are looking for doesn\'t exist or has been moved"
        },
        "Kajabi": {"error": r"<h1>The page you were looking for doesn\'t exist.</h1>"},
        "Thinkific": {
            "error": r"You may have mistyped the address or the page may have moved."
        },
        "Tave": {"error": r"<h1>Error 404: Page Not Found</h1>"},
        "Wishpond": {"error": r"<h1>https://www.wishpond.com/404?campaign=true"},
        "Aftership": {
            "error": r"Oops.</h2><p class=\"text-muted text-tight\">The page you\'re looking for doesn\'t exist."
        },
        "Aha": {"error": r"There is no portal here \.\.\. sending you back to Aha!"},
        "Tictail": {
            "error": r"to target URL: <a href=\"https://tictail.com|Start selling on Tictail."
        },
        "Brightcove": {"error": r"<p class=\"bc-gallery-error-code\">Error Code: 404</p>"},
        "Bigcartel": {"error": r"<h1>Oops! We couldn&#8217;t find that page.</h1>"},
        "ActiveCampaign": {"error": r"alt=\"LIGHTTPD - fly light.\""},
        "Campaignmonitor": {
            "error": r"Double check the URL or <a href=\"mailto:help@createsend.com|Trying to access your account"
        },
        "Acquia": {
            "error": r"The site you are looking for could not be found.|If you are an Acquia Cloud \
        customer and expect to see your site at this address|Web Site Not Found"
        },
        "Proposify": {
            "error": r"If you need immediate assistance, please contact <a href=\"mailto:support@proposify.biz"
        },
        "Simplebooklet": {
            "error": r"We can\'t find this <a href=\"https://simplebooklet.com"
        },
        "GetResponse": {
            "error": r"With GetResponse Landing Pages, lead generation has never been easier"
        },
        "Vend": {"error": r"Looks like you\'ve traveled too far into cyberspace."},
        "Jetbrains": {"error": r"is not a registered InCloud YouTrack."},
        "Smartling": {"error": r"Domain is not configured"},
        "Pingdom": {"error": r"pingdom|Sorry, couldn\'t find the status page"},
        "Tilda": {"error": r"Domain has been assigned|Please renew your subscription"},
        "Surveygizmo": {"error": r"data-html-name"},
        "Mashery": {"error": r"Unrecognized domain <strong>|Unrecognized domain"},
        "Divio": {"error": r"Application not responding"},
        "feedpress": {"error": r"The feed has not been found."},
        "Readme.io": {"error": r"Project doesnt exist... yet!"},
        "statuspage": {"error": r"You are being <a href=\'https>"},
        "zendesk": {"error": r"Help Center Closed"},
        "worksites.net": {"error": r"Hello! Sorry, but the webs>"},
        "Agile CRM": {"error": r"this page is no longer available"},
        "Anima": {
            "error": r"try refreshing in a minute|this is your website and you've just created it"
        },
        # "Fly.io": {"error": r"404 Not Found"},
        "Gemfury": {"error": r"This page could not be found"},
        "HatenaBlog": {"error": r"404 Blog is not found"},
        "Kinsta": {"error": r"No Site For Domain"},
        "LaunchRock": {
            "error": r"It looks like you may have taken a wrong turn somewhere|worry...it happens to all of us"
        },
        "Ngrok": {"error": r"ngrok.io not found"},
        "SmartJobBoard": {
            "error": r"This job board website is either expired or its domain name is invalid"
        },
        # "Strikingly": {"error": r"page not found"},
        "Tumblr": {
            "error": r"Whatever you were looking for doesn\'t currently exist at this address"
        },
        "Uberflip": {
            "error": r"hub domain\, The URL you\'ve accessed does not provide a hub"
        },
        "Unbounce": {"error": r"The requested URL was not found on this server"},
        # "Uptimerobot": {"error": r"page not found"},
    }

    leakcheck_patterns = {
        "patterns": {
            "generic_password_patterns": ["(?i)[\"']?(pass|password|passwd|pwd|passcode|passphrase|pin)[\"']?\\s*[:=]\\s*[\"']([^\"']{6,})[\"']?"],
            "generic_username_patterns": ["(?i)[\"']?(user|username|login|usr|uid|userid|uname|admin_user|root_user|db_user|email)[\"']?\\s*[:=]\\s*[\"']([^\"']{3,})[\"']?"],
            "generic_secret_patterns": ["(?i)[\"']?(secret|token|auth_token|api_key|apikey|access_token|session_token|jwt_token|encryption_key|ssh_key|crypt_key|access_key)[\"']?\\s*[:=]\\s*[\"']([^\"']{8,})[\"']?"],
            "comments_patterns": ["(?i)(?:#|\\/\\/|\\/\\*|<!--)\\s*(pass|password|passwd|pwd|user|username|secret|token|auth_token|api_key|apikey|access_key)\\s*[:=]\\s*['\"]?([a-zA-Z0-9@#$_%&*!+-]{5,})['\"]?"],
            "json_patterns": ["(?i)\"(username|password|api_key|access_token|secret|token|uid)\"\\s*:\\s*\"([^\"]{3,})\""]
        }
    }

    MX_PROVIDER_PATTERNS = [
        {"provider": "Google Workspace", "patterns": ["*.aspmx.l.google.com", "aspmx.l.google.com",
                                                      "alt*.aspmx.l.google.com"], "spf_indicators": ["_spf.google.com", "include:_spf.google.com"]},
        {"provider": "Microsoft 365 / Exchange Online", "patterns": ["*.mail.protection.outlook.com", "mail.protection.outlook.com"], "spf_indicators": [
            "spf.protection.outlook.com", "include:spf.protection.outlook.com"]},
        {"provider": "Zoho Mail", "patterns": ["mx.zoho.com", "mx2.zoho.com", "mx3.zoho.com",
                                               "*.zoho.com"], "spf_indicators": ["include:zoho.com", "include:zoho.eu", "include:zoho.in"]},
        {"provider": "Proton Mail", "patterns": ["*.protonmail.ch", "mail.protonmail.ch",
                                                 "pmx*.protonmail.ch"], "spf_indicators": ["_spf.protonmail.ch", "include:_spf.protonmail.ch"]},
        {"provider": "Fastmail", "patterns": ["in1-smtp.messagingengine.com", "in2-smtp.messagingengine.com",
                                              "*.messagingengine.com"], "spf_indicators": ["spf.messagingengine.com", "include:spf.messagingengine.com"]},
        {"provider": "Rackspace Email", "patterns": [
            "mx1.emailsrvr.com", "mx2.emailsrvr.com", "*.emailsrvr.com"], "spf_indicators": ["include:emailsrvr.com"]},
        {"provider": "Yandex Mail", "patterns": [
            "mx.yandex.net", "*.yandex.net"], "spf_indicators": ["_spf.yandex.net", "include:_spf.yandex.net"]},
        {"provider": "Amazon SES (Inbound)", "patterns": [
            "inbound-smtp.*.amazonaws.com", "inbound-smtp.amazonaws.com"], "spf_indicators": ["amazonses.com", "include:amazonses.com"]},
        {"provider": "Mailgun", "patterns": [
            "mxa.mailgun.org", "mxb.mailgun.org", "*.mailgun.org"], "spf_indicators": ["include:mailgun.org"]},
        {"provider": "Tutanota", "patterns": [
            "mx.tutanota.de", "*.tutanota.de"], "spf_indicators": []},
        {"provider": "GMX Mail", "patterns": [
            "mx00.gmx.net", "mx01.gmx.net", "*.gmx.net"], "spf_indicators": ["spf.gmx.net", "include:spf.gmx.net"]},
        {"provider": "IONOS (1&1)", "patterns": ["mx00.ionos.com", "mx01.ionos.com", "mx00.1and1.com",
                                                 "mx01.1and1.com", "*.ionos.com"], "spf_indicators": ["_spf.perfora.net", "_spf.kundenserver.de"]},
        {"provider": "Tencent QQ Mail / Exmail", "patterns": ["mx.mail.qq.com", "mx1.qq.com",
                                                              "exmail.qq.com", "*.qq.com"], "spf_indicators": ["spf.mail.qq.com", "include:spf.mail.qq.com"]},
    ]

    directories_to_scan = [
        "/admin/", "/administrator/", "/cpanel/", "/phpmyadmin/", "/dbadmin/", "/admin.php", "/admin/login.php", "/manage/", "/config/", "/install/", "/server-status", "/server-info", "/.env", "/.git/", "/.git/config", "/.htaccess", "/backup/", "/backups/", "/old/", "/test/", "/tmp/", "/private/", "/logs/", "/uploads/", "/data/", "/includes/", "/misc/", "/sites/", "/themes/", "/modules/"
    ]
