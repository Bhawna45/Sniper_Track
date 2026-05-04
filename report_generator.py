from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet


def generate_pdf_report(data):
    doc = SimpleDocTemplate("reports/report.pdf")
    styles = getSampleStyleSheet()

    content = []

    content.append(Paragraph("PDF Malware Analysis Report", styles["Title"]))
    content.append(Spacer(1, 10))

    content.append(Paragraph(f"File: {data['file']}", styles["Normal"]))
    content.append(Spacer(1, 10))

    content.append(Paragraph(f"Metadata: {data['metadata']}", styles["Normal"]))
    content.append(Spacer(1, 10))

    content.append(Paragraph(f"Keywords: {data['keywords']}", styles["Normal"]))
    content.append(Spacer(1, 10))

    content.append(Paragraph(f"JavaScript Flags: {data['js_flags']}", styles["Normal"]))
    content.append(Spacer(1, 10))

    content.append(Paragraph(f"IOCs: {data['iocs']}", styles["Normal"]))
    content.append(Spacer(1, 10))

    content.append(Paragraph(f"Risk Level: {data['risk']}", styles["Heading2"]))

    doc.build(content)