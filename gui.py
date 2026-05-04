import tkinter as tk
from tkinter import filedialog, messagebox
from tkinter import ttk
import threading
import os

from analyzer.metadata import extract_metadata
from analyzer.objects import scan_keywords
from analyzer.javascript import detect_js_patterns
from analyzer.ioc import extract_iocs
from analyzer.risk import calculate_risk
from report_generator import generate_pdf_report
from virustotal import scan_file, get_scan_result


def analyze_and_display(file):
    try:
        progress.start()

        ext = os.path.splitext(file)[1].lower()

        # -------- DEFAULT VALUES --------
        metadata = {}
        keywords = []
        js = []
        iocs = {"urls": [], "ips": []}

        # -------- PDF ANALYSIS --------
        if ext == ".pdf":
            metadata = extract_metadata(file)
            keywords = scan_keywords(file)

            with open(file, "rb") as f:
                content = f.read().decode(errors="ignore")

            js = detect_js_patterns(content)
            iocs = extract_iocs(content)

        # -------- GENERIC FILE ANALYSIS --------
        else:
            metadata = {
                "file_name": os.path.basename(file),
                "file_size": f"{round(os.path.getsize(file)/1024, 2)} KB",
                "type": ext
            }

            try:
                with open(file, "rb") as f:
                    content = f.read(200000).decode(errors="ignore")

                iocs = extract_iocs(content)
            except:
                pass

        # -------- RISK --------
        risk = calculate_risk({
            "keywords": keywords,
            "js": js,
            "iocs": iocs
        })

        result = {
            "file": file,
            "metadata": metadata,
            "keywords": keywords,
            "js_flags": js,
            "iocs": iocs,
            "risk": risk
        }

        output_text.delete("1.0", tk.END)
        output_text.insert(tk.END, "⏳ Running analysis...\n")
        root.update()

        generate_pdf_report(result)

        # -------- VIRUSTOTAL --------
        output_text.insert(tk.END, "🌐 Uploading to VirusTotal...\n")
        root.update()

        file_id = scan_file(file)

        if file_id == "RATE_LIMIT":
            vt_result = "⚠️ Rate limit hit. Wait 1 min."

        elif file_id:
            output_text.insert(tk.END, "⏳ Waiting for scan...\n")
            root.update()

            vt_data = get_scan_result(file_id)

            if vt_data:
                malicious = vt_data["malicious"]
                suspicious = vt_data["suspicious"]

                if malicious > 0:
                    vt_result = f"🔴 DANGEROUS ({malicious} engines flagged)"
                elif suspicious > 0:
                    vt_result = f"🟡 SUSPICIOUS ({suspicious} engines flagged)"
                else:
                    vt_result = "🟢 CLEAN (0 engines flagged)"
            else:
                vt_result = "⏳ Scan taking longer… try later"

        else:
            vt_result = "❌ Upload failed"

        # -------- OUTPUT --------
        output_text.delete("1.0", tk.END)

        output_text.insert(tk.END, "========== FILE ANALYSIS ==========\n\n")
        output_text.insert(tk.END, f"📄 File: {file}\n\n")

        output_text.insert(tk.END, "--- Metadata ---\n")
        output_text.insert(tk.END, f"{metadata}\n\n")

        output_text.insert(tk.END, "--- Keywords ---\n")
        output_text.insert(tk.END, f"{keywords}\n\n")

        output_text.insert(tk.END, "--- JavaScript Flags ---\n")
        output_text.insert(tk.END, f"{js}\n\n")

        output_text.insert(tk.END, "--- IOCs ---\n")
        output_text.insert(tk.END, f"{iocs}\n\n")

        if "LOW" in risk:
            output_text.insert(tk.END, f"🟢 Risk Level: {risk}\n", "green")
        elif "MEDIUM" in risk:
            output_text.insert(tk.END, f"🟡 Risk Level: {risk}\n", "yellow")
        else:
            output_text.insert(tk.END, f"🔴 Risk Level: {risk}\n", "red")

        output_text.insert(tk.END, f"\n🛡 VirusTotal: {vt_result}\n")
        output_text.insert(tk.END, "\n=================================")

        progress.stop()

    except Exception as e:
        progress.stop()
        messagebox.showerror("Error", str(e))


def upload_file():
    file_path = filedialog.askopenfilename(
        filetypes=[
            ("All Files", "*.*"),
            ("PDF Files", "*.pdf"),
            ("Executables", "*.exe"),
            ("Images", "*.jpg *.png"),
            ("Archives", "*.zip *.rar")
        ]
    )

    if file_path:
        threading.Thread(target=analyze_and_display, args=(file_path,)).start()


# -------- UI --------
root = tk.Tk()
root.title("Universal Malware Analyzer")
root.geometry("700x550")
root.configure(bg="#000000")

title = tk.Label(root, text="Universal Malware Analyzer",
                 font=("Arial", 16, "bold"),
                 fg="#00ff00", bg="#000000")
title.pack(pady=10)

btn = tk.Button(root, text="Upload & Analyze File",
                command=upload_file,
                bg="#ff4d4d", fg="white")
btn.pack(pady=5)

progress = ttk.Progressbar(root, orient="horizontal",
                           length=300, mode="indeterminate")
progress.pack(pady=10)

output_text = tk.Text(root, height=20, width=80,
                      bg="#000000", fg="#00ff00",
                      font=("Consolas", 10))

output_text.tag_config("green", foreground="lightgreen")
output_text.tag_config("yellow", foreground="yellow")
output_text.tag_config("red", foreground="red")

output_text.pack(pady=10)

root.mainloop()