import requests
import time

API_KEY = "8c51a7e12735a8b3aa7a43e68ba9b130f46400db1a33f103b03b08c0832bf7be"


def scan_file(file_path):
    url = "https://www.virustotal.com/api/v3/files"

    headers = {
        "x-apikey": API_KEY
    }

    try:
        with open(file_path, "rb") as f:
            files = {"file": (file_path, f)}
            response = requests.post(url, headers=headers, files=files, timeout=30)

        if response.status_code == 200:
            return response.json()["data"]["id"]

        elif response.status_code == 429:
            return "RATE_LIMIT"

        else:
            print("Upload Error:", response.status_code)
            print(response.text)
            return None

    except Exception as e:
        print("Exception:", e)
        return None


def get_scan_result(file_id):
    url = f"https://www.virustotal.com/api/v3/analyses/{file_id}"

    headers = {
        "x-apikey": API_KEY
    }

    for _ in range(18):  # ~90 seconds wait
        try:
            response = requests.get(url, headers=headers, timeout=15)

            if response.status_code == 200:
                data = response.json()["data"]["attributes"]

                if data["status"] == "completed":
                    stats = data["stats"]

                    return {
                        "malicious": stats.get("malicious", 0),
                        "harmless": stats.get("harmless", 0),
                        "suspicious": stats.get("suspicious", 0)
                    }
                else:
                    time.sleep(5)

            elif response.status_code == 429:
                time.sleep(10)

            else:
                print("Fetch Error:", response.status_code)
                print(response.text)
                return None

        except Exception as e:
            print("Fetch Exception:", e)
            time.sleep(5)

    return None