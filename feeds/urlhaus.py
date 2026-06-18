import requests

URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"


def fetch_data():
    response = requests.get(URLHAUS_URL, params={"limit": 1000})
    if response.status_code == 200:
        return response.json().get("urls", [])
    else:
        print(f"Error: {response.status_code}")
        return None


def process_data(data, standardize_indicator_type):
    logs = []
    for entry in data:
        indicator_value = entry.get("url", "")
        indicator_type = standardize_indicator_type("url", indicator_value)
        log_entry = {
            "ddsource": "urlhaus",
            "ddtags": f"feed:urlhaus,type:{indicator_type},threat:{entry.get('threat', '')}",
            "hostname": "urlhaus_api",
            "message": f"URLhaus | Type: {indicator_type} | Indicator: {indicator_value}",
            "service": "threat_intel_ingestion",
            "status": "info",
            "feed_id": entry.get("id", ""),
            "feed_name": "URLhaus",
            "feed_description": f"Threat: {entry.get('threat', '')}, Status: {entry.get('url_status', '')}",
            "feed_created": entry.get("date_added", ""),
            "indicator_type": indicator_type,
            "indicator_value": indicator_value,
            "confidence": "high",
            "reporter": entry.get("reporter", ""),
        }
        logs.append(log_entry)
    return logs
