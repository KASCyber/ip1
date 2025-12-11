from flask import Flask, request, jsonify, Blueprint
import threading
import time
import uuid
from app.modules.WordpressTesting import WordpressTesting
import re

wp_blueprint = Blueprint('wordpress', __name__, url_prefix="/wp")
w = WordpressTesting()
# Enable CORS for all routes

# WordPress testing tasks
wp_tasks = [
    ("Live Status", w.is_site_online),
    ("WordPress Version", w.get_wp_version),
    ("XML-RPC Methods", w.get_xmlrpc_methods),
    ("Security Headers", w.analyze_security_headers),
    ("Usernames Found", w.enumerate_users),
    ("Exposed Folders", w.Exposed_folders),
    ("Usernames Found by author query", w.enumerate_users_with_author_query),
]


wp_tasks_results = {}  # Store results for WordPress tasks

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


@wp_blueprint.route("/wordpress_test", methods=["POST"])
def start_wordpress_analysis():
    data = request.json
    domain = data.get("domain")

    if not domain:
        return jsonify({"error": "Domain is required"}), 400

    if not validate_domain(domain):
        return jsonify({"error": "Invalid domain"}), 400

    task_id = str(uuid.uuid4())  # Generate unique task ID
    wp_tasks_results[task_id] = {
        "status": "processing",
        "completed_tasks": 0,
        "total_tasks": len(wp_tasks),
        "results": []
    }

    # Start a background thread
    threading.Thread(target=process_domain, args=(
        task_id, domain, wp_tasks, wp_tasks_results)).start()

    return jsonify({"task_id": task_id})


@wp_blueprint.route("/status/<task_id>", methods=["GET"])
def get_status(task_id):
    if task_id in wp_tasks_results:
        return jsonify(wp_tasks_results[task_id])
    else:
        return jsonify({"error": "Invalid task ID"}), 404


@wp_blueprint.route("/run_task", methods=["POST"])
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
    for title, f_func in wp_tasks:
        print(title, f_func)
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

