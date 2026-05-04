import json
import argparse

from analyzer.metadata import extract_metadata
from analyzer.objects import scan_keywords
from analyzer.javascript import detect_js_patterns
from analyzer.ioc import extract_iocs
from analyzer.risk import calculate_risk


def save_report(data):
    with open("reports/report.json", "w") as f:
        json.dump(data, f, indent=4)


def analyze_pdf(file):
    # Metadata
    metadata = extract_metadata(file)

    # Keywords
    keywords = scan_keywords(file)

    # Read content
    with open(file, "rb") as f:
        content = f.read().decode(errors="ignore")

    # JS + IOCs
    js = detect_js_patterns(content)
    iocs = extract_iocs(content)

    # Risk
    risk = calculate_risk({
        "keywords": keywords,
        "js": js,
        "iocs": iocs
    })

    # Save report
    save_report({
        "metadata": metadata,
        "keywords": keywords,
        "js_flags": js,
        "iocs": iocs,
        "risk": risk
    })

    # Print output
    print("\n========== PDF MALWARE ANALYSIS ==========")
    print(f"📄 File: {file}")

    print("\n--- Metadata ---")
    print(metadata)

    print("\n--- Keywords ---")
    print(keywords)

    print("\n--- JavaScript Flags ---")
    print(js)

    print("\n--- IOCs ---")
    print(iocs)

    print("\n🚨 Risk Level:", risk)
    print("=========================================")


# CLI
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PDF Malware Analyzer")
    parser.add_argument("file", help="Path to PDF file")

    args = parser.parse_args()

    try:
        analyze_pdf(args.file)
    except Exception as e:
        print("❌ Error:", e)