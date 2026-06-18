import importlib
import os
from datadog_api_client import ApiClient, Configuration
from datadog_api_client.v2.api.logs_api import LogsApi


def send_logs_to_datadog(logs):
    configuration = Configuration()
    configuration.api_key["apiKeyAuth"] = os.environ["DD_API_KEY"]

    with ApiClient(configuration) as api_client:
        api_instance = LogsApi(api_client)
        try:
            api_instance.submit_log(body=logs)
            return len(logs)
        except Exception as e:
            print(f"Error sending logs to Datadog: {e}")
            return 0


def standardize_indicator_type(indicator_type, indicator_value):
    indicator_type = indicator_type.lower()

    if indicator_type in ["url", "uri", "domain", "hostname"]:
        if "://" in indicator_value:
            return "url"
        elif indicator_value.count(".") >= 1:
            return "domain"
        else:
            return "hostname"

    elif indicator_type in ["ip", "ipv4", "ipv6", "ip:port"]:
        return "ip"

    elif indicator_type in [
        "md5", "sha1", "sha256",
        "filehash-sha256", "filehash-sha1",
        "sha256_hash", "md5_hash", "sha1_hash",
    ]:
        if len(indicator_value) == 32:
            return "md5"
        elif len(indicator_value) == 40:
            return "sha1"
        elif len(indicator_value) == 64:
            return "sha256"
        else:
            return "filehash"

    elif indicator_type in ["email", "email_address"]:
        return "email"

    elif indicator_type in ["cve", "cve_id"]:
        return "cve"

    elif indicator_type in ["filename", "file"]:
        return "file"

    elif not indicator_type:
        return "unknown"

    else:
        return indicator_type


def process_feed(feed_name):
    try:
        feed_module = importlib.import_module(f"feeds.{feed_name}")
        feed_data = feed_module.fetch_data()
        if not feed_data:
            print(f"No data found for {feed_name} or an error occurred.")
            return 0

        logs = feed_module.process_data(feed_data, standardize_indicator_type)
        iocs_submitted = send_logs_to_datadog(logs)
        print(f"Total IOCs submitted to Datadog from {feed_name}: {iocs_submitted}")
        return iocs_submitted
    except ImportError:
        print(f"Feed module {feed_name} not found.")
        return 0
    except Exception as e:
        print(f"Error processing {feed_name}: {e}")
        return 0


def main():
    feeds = [
        "cisa",
        "openphish",
        "malwarebazaar",
        "feodotracker",
        "threatfox",
        "urlhaus",
        "alienvault_otx",
    ]
    total_iocs = 0

    for feed in feeds:
        total_iocs += process_feed(feed)

    print(f"\nTotal IOCs submitted across all feeds: {total_iocs}")


if __name__ == "__main__":
    main()
