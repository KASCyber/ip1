from flask import Flask, request, jsonify, Blueprint
import threading
import time
import uuid
from app.modules.info_gathering import all_functions
from app.modules.WordpressTesting import WordpressTesting
import re

domain_blueprint = Blueprint('domain', __name__)
f = all_functions()
w = WordpressTesting()
# Enable CORS for all routes

# Domain analysis tasks
domain_tasks = [
    ("DNS records", f.get_dns_records),
    ("WAF details", f.detect_waf),
    ("Email Provider", f.detect_email_provider),
    ("DMARC record", f.get_dmarc_record),
    ("DKIM Checker", f.dkim_checker),
    ("SPF record", f.get_spf_record),
    ("IP History", f.get_iphistory_info),
    ("Subdomain list", f.fetch_subdomains),
    ("Subdomain Takeover check", f.check_subdomain_takeover),
    ("Check Subdomain CNAMEs", f.check_subdomain_cnames),
    ("WHOIS lookup", f.perform_whois_lookup),
    ("PTR Record", f.check_ptr_record),
    ("CNAME Record", f.check_cname_record),
    ("A record IP information", f.get_ip_info_from_a_record),
    ("WWW record IP information", f.get_ip_info_from_www_record),
    ("TXT records", f.get_txt_records),
    ("CMS detection", f.detect_cms),
    ("Robots.txt", f.check_robots_txt),
    ("Security.txt", f.check_security_txt),
    ("SSL Chain analysis", f.get_ssl_chain_details),
    ("DNS over HTTPS Status", f.check_dns_over_https),
    ("DNSSEC Check", f.check_dnssec),
    ("Security Headers Check", f.analyze_security_headers),
    ("Domain Threat Intel", f.get_threat_intel_links),
    ("Other TLDs", f.check_other_tlds),
    ("Zone Transfer check", f.check_zone_transfer),
    ("Common directories check", f.check_different_directories),
    # ("SSL lab report", f.fetch_ssl_labs_report_table),
    # ("Open Ports", f.scan_ports)
]

# WordPress testing tasks
wp_tasks = [
    ("Live Status", w.is_site_online),
    ("WordPress Version", w.get_wp_version),
    ("XML-RPC Methods", w.get_xmlrpc_methods),
]

task_results = {}  # Store results for each task_id

# Function to process domain


def process_domain(task_id, domain, tasks, results):
    """ Background worker to process domain tasks asynchronously """
    total_tasks = len(tasks)
    completed_tasks = 0

    for title, func in tasks:
        try:
            result = func(domain)
            results[task_id]["results"].append(
                {"title": title, "data": result})
        except Exception as e:
            print(f"Error processing task {title} for domain {domain}: {e}")
            results[task_id]["results"].append(
                {"title": title, "data": [{"Field": "Error", "Value": str(e)}]})

        completed_tasks += 1
        results[task_id]["completed_tasks"] = completed_tasks
        time.sleep(1)  # Simulate delay

    results[task_id]["status"] = "completed"


def validate_domain(domain: str) -> bool:
    if len(domain) > 253:
        return False
    if domain.endswith("."):
        domain = domain[:-1]
    allowed = re.compile(
        r"^(?=.{1,253}$)(?!-)[A-Z\d-]{1,63}(?<!-)(\.(?!-)[A-Z\d-]{1,63}(?<!-))*\.?$",
        re.IGNORECASE
    )
    return allowed.match(domain) is not None


def check_domain_existence(domain: str) -> bool:
    try:
        import dns.resolver
        dns.resolver.resolve(domain, 'A')
        return True
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout):
        return False


@domain_blueprint.route("/start_analysis", methods=["POST"])
def start_analysis():
    data = request.json
    domain = data.get("domain")

    if not domain:
        return jsonify({"error": "Domain is required"}), 400

    if not validate_domain(domain):
        return jsonify({"error": "Invalid domain"}), 400

    if not check_domain_existence(domain):
        return jsonify({"error": "Domain does not exist"}), 400

    task_id = str(uuid.uuid4())  # Generate unique task ID
    task_results[task_id] = {
        "status": "processing",
        "completed_tasks": 0,
        "total_tasks": len(domain_tasks),
        "results": []
    }

    # Start a background thread
    threading.Thread(target=process_domain, args=(
        task_id, domain, domain_tasks, task_results)).start()

    return jsonify({"task_id": task_id})


# @domain_blueprint.route("/wordpress_test", methods=["POST"])
# def start_wordpress_analysis():
#     data = request.json
#     domain = data.get("domain")

#     if not domain:
#         return jsonify({"error": "Domain is required"}), 400

#     if not validate_domain(domain):
#         return jsonify({"error": "Invalid domain"}), 400

#     task_id = str(uuid.uuid4())  # Generate unique task ID
#     wp_tasks_results[task_id] = {
#         "status": "processing",
#         "completed_tasks": 0,
#         "total_tasks": len(wp_tasks),
#         "results": []
#     }

#     # Start a background thread
#     threading.Thread(target=process_domain, args=(
#         task_id, domain, wp_tasks, wp_tasks_results)).start()

#     return jsonify({"task_id": task_id})


@domain_blueprint.route("/status/<task_id>", methods=["GET"])
def get_status(task_id):
    if task_id in task_results:
        return jsonify(task_results[task_id])
    else:
        return jsonify({"error": "Invalid task ID"}), 404


@domain_blueprint.route("/run_task", methods=["POST"])
def run_task():
    data = request.json
    domain = data.get("domain")
    task_name = data.get("task_name")

    if not domain or not task_name:
        return jsonify({"error": "Domain and task_name are required"}), 400

    if not validate_domain(domain):
        return jsonify({"error": "Invalid domain"}), 400

    # Find the function for the requested task name
    func = None
    for title, f_func in domain_tasks:
        if title.lower() == task_name.lower():
            func = f_func
            break

    if not func:
        return jsonify({"error": "Task not found"}), 404

    try:
        result = func(domain)
        return jsonify({"title": task_name, "data": result})
    except Exception as e:
        return jsonify({"title": task_name, "data": [{"Field": "Error", "Value": str(e)}]})


@domain_blueprint.route('/getip', methods=["GET"])
def getip():
    try:
        ip = request.headers.get('X-Forwarded-For', request.remote_addr)
        # print(request.headers)
        return jsonify({
            "ip": ip
        })
    except Exception as e:
        return jsonify({
            "error": "Unable to fetch server"
        })
