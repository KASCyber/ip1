from flask import Flask, request, jsonify, Blueprint
import threading
import time
import uuid
from app.VulnScanner.CVEs.react2shell import react2shell
import re

vuln_scanner_blueprint = Blueprint('vuln_scanner', __name__, url_prefix="/vuln")

vuln = react2shell()

# WordPress testing tasks
vuln_tasks = [
    ("React2Shell CVE-2025-55182/CVE-2025-66478", vuln.check_vulnerability)
]

vuln_tasks_results = {}  # Store results for vuln tasks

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
            results[task_id]["results"].append(
                {"title": title, "data": [{"Field": "Error", "Value": str(e)}]})

        completed_tasks += 1
        results[task_id]["completed_tasks"] = completed_tasks
        time.sleep(1)  # Simulate delay

    results[task_id]["status"] = "completed"

@vuln_scanner_blueprint.route("/vuln_test", methods=["POST"])
def start_vulnerability_analysis():
    try:
        data = request.json
        domain = data.get("domain")

        if not domain:
            return jsonify({"error": "Domain is required"}), 400

        if not validate_domain(domain):
            return jsonify({"error": "Invalid domain"}), 400

        task_id = str(uuid.uuid4())  # Generate unique task ID
        vuln_tasks_results[task_id] = {
            "status": "processing",
            "completed_tasks": 0,
            "total_tasks": len(vuln_tasks),
            "results": []
        }

        # Start a background thread
        threading.Thread(target=process_domain, args=(task_id, domain, vuln_tasks, vuln_tasks_results)).start()

        return jsonify({"task_id": task_id})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@vuln_scanner_blueprint.route("/status/<task_id>", methods=["GET"])
def get_status(task_id):
    if task_id in vuln_tasks_results:
        return jsonify(vuln_tasks_results[task_id])
    else:
        return jsonify({"error": "Invalid task ID"}), 404