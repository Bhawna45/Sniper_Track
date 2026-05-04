def calculate_risk(data):
    score = 0

    if data["keywords"]:
        score += 2
    if data["js"]:
        score += 3
    if data["iocs"]["urls"]:
        score += 3

    if score >= 6:
        return "HIGH RISK"
    elif score >= 3:
        return "MEDIUM RISK"
    else:
        return "LOW RISK"