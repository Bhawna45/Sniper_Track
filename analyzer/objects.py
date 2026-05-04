def scan_keywords(file):
    keywords = ["/JavaScript", "/JS", "/OpenAction", "/EmbeddedFile"]
    found = []

    with open(file, "rb") as f:
        content = f.read().decode(errors="ignore")

        for key in keywords:
            if key in content:
                found.append(key)

    return found