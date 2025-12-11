from flask import Flask, request, jsonify, Blueprint
import threading
import time
import uuid
from app.modules.securitytrails import securitytrails
import re
from app.config.settings import Config
import json
conf = Config()

hp_blueprint = Blueprint('HistoricalData', __name__, url_prefix="/hp")
SecurityTrailsObj = securitytrails(
    api_key=conf.API_KEYS["SECURITY_TRAILS_API_KEY"])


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
        return [{"Field": "Error", "Value": f"Failed to fetch IP history: {str(e)}"}]


@hp_blueprint.route('/historical_whois_lookup', methods=['POST'])
def historical_whois_lookup():
    """
    Endpoint to perform a historical WHOIS lookup for a given domain.
    Returns data in the specified format.
    """
    data = request.json
    domain = data.get("domain")
    print(f"Domain: {domain}")
    try:
        if not domain:
            return jsonify({"error": "Domain is required"}), 400

        if not validate_domain(domain):
            return jsonify({"error": "Invalid domain"}), 400

        who_history = SecurityTrailsObj.get_history_whois(domain)
        # If who_history is a JSON string, parse it
        if isinstance(who_history, str):
            who_history = json.loads(who_history)

        # Prepare response in the required format
        response = {
            "endpoint": f"/v1//history/{domain}/whois",
            "result": {
                "count": len(who_history.get("items", [])) if "items" in who_history else 0,
                "items": who_history.get("items", [])
            }
        }

        print(f"Response: {response}")
        return jsonify(response), 200
    except Exception as e:
        return jsonify({"error": f"Failed to fetch WHOIS history: {str(e)}"}), 500
