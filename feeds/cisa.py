import requests
import time

CISA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch_data(max_retries=3, retry_delay=5, timeout=60):
    for attempt in range(max_retries):
        try:
            response = requests.get(CISA_URL, timeout=timeout)
            response.raise_for_status()
            return response.json().get("vulnerabilities", [])
        except requests.exceptions.RequestException as e:
            print(f"Attempt {attempt + 1} failed: {e}")
            if attempt < max_retries - 1:
                print(f"Retrying in {retry_delay} seconds...")
                time.sleep(retry_delay)
            else:
                print("Max retries reached. Unable to fetch data.")
                return None


def process_data(data, standardize_indicator_type):
    logs = []
    for entry in data:
        cve_id = entry.get("cveID", "")
        product = entry.get("product", "")
        log_entry = {
            "ddsource": "cisa",
            "ddtags": f"feed:cisa,type:cve,product:{product}",
            "hostname": "cisa_api",
            "message": f"CISA | CVE: {cve_id} | Product: {product}",
            "service": "threat_intel_ingestion",
            "status": "info",
            "feed_id": cve_id,
            "feed_name": "CISA Known Exploited Vulnerabilities",
            "feed_description": entry.get("shortDescription", ""),
            "feed_created": entry.get("dateAdded", ""),
            "indicator_type": standardize_indicator_type("cve", cve_id),
            "indicator_value": cve_id,
            "confidence": "high",
            "reporter": "CISA",
            "required_action": entry.get("requiredAction", ""),
            "due_date": entry.get("dueDate", ""),
            "vendor_project": entry.get("vendorProject", ""),
        }
        logs.append(log_entry)
    return logs
