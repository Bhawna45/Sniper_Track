def detect_js_patterns(content):
    suspicious = [
        "eval", "unescape", "base64",
        "fromCharCode", "document.write",
        "this.exportDataObject"
    ]

    detected = []

    for s in suspicious:
        if s.lower() in content.lower():
            detected.append(s)

    return detected