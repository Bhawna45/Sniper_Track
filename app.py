from flask import Flask, request, jsonify
from main import analyze_pdf
import os

app = Flask(__name__)

@app.route("/")
def home():
    return "PDF Analyzer Running"

@app.route("/analyze", methods=["POST"])
def analyze():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"})

    file = request.files["file"]

    if file.filename == "":
        return jsonify({"error": "Empty filename"})

    filepath = os.path.join("temp.pdf")
    file.save(filepath)

    result = analyze_pdf(filepath)

    return jsonify(result)

if __name__ == "__main__":
    app.run(debug=True)