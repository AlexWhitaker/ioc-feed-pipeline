"""Feodo Tracker is a threat intelligence feed that provides information on Botnet Command and Control (C2) servers.
These C2 servers are used by cybercriminals to control infected devices that are part of a botnet.
By blocking access to these C2 servers, you can disrupt the operations of these botnets and mitigate the potential damage they can cause.
"""

import requests
import csv
from io import StringIO
import logging

logger = logging.getLogger("feodotracker")

FEODOTRACKER_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"


def fetch_data():
    response = requests.get(FEODOTRACKER_URL)
    if response.status_code == 200:
        csv_data = StringIO(response.text)
        reader = csv.DictReader(filter(lambda row: row[0] != "#", csv_data))
        return list(reader)
    else:
        logger.error("Error fetching data from FeodoTracker", extra={"status_code": response.status_code})
        return None


def process_data(data, standardize_indicator_type):
    logs = []
    for entry in data:
        indicator_type = standardize_indicator_type("ip", entry.get("ip_address", ""))
        log_entry = {
            "ddsource": "threat_intel_ingestion",
            "ddtags": f"feed:feodotracker,type:{indicator_type},malware_family:{entry.get('malware', '')}",
            "hostname": "feodotracker_feed",
            "message": f"Feodo Tracker | Type: {indicator_type} | IP: {entry.get('ip_address', '')} | Malware: {entry.get('malware', '')}",
            "service": "feodotracker",
            "status": "info",
            "feed": {
                "name": "Feodo Tracker",
                "description": "Botnet C2 server",
                "url": FEODOTRACKER_URL,
                "category": "botnet",
                "provider": "abuse.ch"
            },
            "threat": {
                "indicator": {
                    "type": indicator_type,
                    "value": entry.get("ip_address", ""),
                    "first_seen": entry.get("first_seen_utc", ""),
                },
                "malware": {
                    "family": entry.get("malware", ""),
                    "type": "botnet"
                }
            },
            "confidence": "high",
            "reporter": "Feodo Tracker",
        }
        logs.append(log_entry)
    return logs
