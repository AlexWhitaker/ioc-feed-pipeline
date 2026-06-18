import os
import json
import requests

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"


def fetch_data():
    headers = {"API-KEY": os.environ["THREATFOX_API_KEY"]}
    data = {"query": "get_iocs", "days": 1}
    response = requests.post(THREATFOX_URL, headers=headers, data=json.dumps(data))
    if response.status_code == 200:
        return response.json().get("data", [])
    else:
        print(f"Error: {response.status_code}")
        return None


def process_data(data, standardize_indicator_type):
    logs = []
    for entry in data:
        indicator_type = standardize_indicator_type(entry["ioc_type"], entry["ioc"])
        log_entry = {
            "ddsource": "threatfox",
            "ddtags": f"feed:threatfox,type:{indicator_type},threat_type:{entry['threat_type']},malware:{entry['malware']}",
            "hostname": "threatfox_api",
            "message": f"ThreatFox | Type: {indicator_type} | Indicator: {entry['ioc']}",
            "service": "threat_intel_ingestion",
            "status": "info",
            "feed_id": entry["id"],
            "feed_name": "ThreatFox",
            "feed_description": f"Threat: {entry['threat_type']}, Malware: {entry['malware']}",
            "feed_created": entry["first_seen"],
            "indicator_type": indicator_type,
            "indicator_value": entry["ioc"],
            "confidence": entry["confidence_level"],
            "reporter": entry["reporter"],
        }
        logs.append(log_entry)
    return logs
