from PyPDF2 import PdfReader

def extract_metadata(file):
    reader = PdfReader(file)
    meta = reader.metadata

    if meta is None:
        return {
            "author": "Not Found",
            "creator": "Not Found",
            "producer": "Not Found"
        }

    return {
        "author": meta.get("/Author", "Not Found"),
        "creator": meta.get("/Creator", "Not Found"),
        "producer": meta.get("/Producer", "Not Found")
    }