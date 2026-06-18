import os
import requests

OTX_BASE_URL = "https://otx.alienvault.com/api/v1"


def fetch_data():
    url = f"{OTX_BASE_URL}/pulses/subscribed"
    headers = {"X-OTX-API-KEY": os.environ["OTX_API_KEY"]}
    params = {"limit": 10}

    response = requests.get(url, headers=headers, params=params)
    if response.status_code == 200:
        return response.json()["results"]
    else:
        print(f"Error: {response.status_code}")
        return None


def process_data(data, standardize_indicator_type):
    logs = []
    for pulse in data:
        indicators = get_pulse_indicators(pulse["id"])
        if indicators:
            for indicator in indicators:
                log_entry = {
                    "ddsource": "alienvault_otx",
                    "ddtags": f"feed:alienvault_otx,pulse:{pulse['id']},type:{indicator['type']}",
                    "hostname": "otx_api",
                    "message": f"AlienVault OTX | Pulse: {pulse['name']} | Indicator: {indicator['indicator']}",
                    "service": "threat_intel_ingestion",
                    "status": "info",
                    "feed_id": pulse["id"],
                    "feed_name": pulse["name"],
                    "feed_description": pulse["description"],
                    "feed_created": pulse["created"],
                    "indicator_type": standardize_indicator_type(
                        indicator["type"], indicator["indicator"]
                    ),
                    "indicator_value": indicator["indicator"],
                }
                logs.append(log_entry)
    return logs


def get_pulse_indicators(pulse_id):
    url = f"{OTX_BASE_URL}/pulses/{pulse_id}/indicators"
    headers = {"X-OTX-API-KEY": os.environ["OTX_API_KEY"]}

    response = requests.get(url, headers=headers)
    if response.status_code == 200:
        return response.json()["results"]
    else:
        print(f"Error: {response.status_code}")
        return None
