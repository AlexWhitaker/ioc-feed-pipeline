import requests

OPENPHISH_URL = "https://openphish.com/feed.txt"


def fetch_data():
    response = requests.get(OPENPHISH_URL)
    if response.status_code == 200:
        return response.text.splitlines()
    else:
        print(f"Error: {response.status_code}")
        return None


def process_data(data, standardize_indicator_type):
    logs = []
    for url in data:
        indicator_type = standardize_indicator_type("url", url)
        log_entry = {
            "ddsource": "openphish",
            "ddtags": f"feed:openphish,type:{indicator_type}",
            "hostname": "openphish_feed",
            "message": f"OpenPhish | Type: {indicator_type} | URL: {url}",
            "service": "threat_intel_ingestion",
            "status": "info",
            "feed_name": "OpenPhish",
            "feed_description": "Phishing URL",
            "indicator_type": indicator_type,
            "indicator_value": url,
            "confidence": "high",
            "reporter": "OpenPhish",
        }
        logs.append(log_entry)
    return logs
