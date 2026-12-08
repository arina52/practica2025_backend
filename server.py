from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename
from PyPDF2 import PdfReader
import os
from extract import extract_signatures_and_verify
import base64

app = Flask(__name__)

UPLOAD_FOLDER = "uploads"
ALLOWED_EXTENSIONS = {"pdf"}

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def magic_byte_check(file_bytes: bytes) -> bool:
    head = file_bytes[:1024]
    return b"%PDF-1." in head

def size_check(file_bytes: bytes, max_size_mb=20) -> bool:
    return len(file_bytes) <= max_size_mb * 1024 * 1024

def clean_pdf_value(val):
    if isinstance(val, str) and val.startswith("/"):
        return val[1:]
    return str(val)

def extract_fields_from_pdf(filepath):
    reader = PdfReader(filepath)
    fields = reader.get_fields()
    extracted = []
    
    if fields: 
        for name, field in fields.items():
            field_type = field.get("/FT")
            value = clean_pdf_value(field.get("/V", ""))

            if field_type == "/Tx": 
                extracted.append({
                    "name": name,
                    "value": str(value),
                    "type": "textbox"
                })

            elif field_type == "/Ch": 
                options = field.get("/Opt")
                option_list = []
                if options:
                    for opt in options:
                        if isinstance(opt, list):
                            option_list.append(str(opt[0]))
                        else:
                            option_list.append(str(opt))
                extracted.append({
                    "name": name,
                    "value": str(value),
                    "type": "choice",
                    "options": option_list
                })

            elif field_type == "/Btn":  
                extracted.append({
                    "name": name,
                    "value": str(value),
                    "type": "button"
                })
    return extracted

@app.route("/api/upload", methods=["POST"])
def upload_file():
    filename = request.headers.get("X-Filename")
    if not filename:
        return jsonify({"error": "No filename provided"}), 400

    if not allowed_file(filename):
        return jsonify({"error": "File type not allowed"}), 415
    
    filename = secure_filename(filename)

    file_bytes = request.data
    if not size_check(file_bytes):
        return jsonify({"error": "File size exceeds limit"}), 413
    
    if not file_bytes:
        return jsonify({"error": "No file data received"}), 400
    
    if not magic_byte_check(file_bytes):
        return jsonify({"error": "File is not a valid PDF"}), 415
    
    filepath = os.path.join(UPLOAD_FOLDER, filename)
    with open(filepath, "wb") as f:
        f.write(file_bytes)

    extracted_fields = extract_fields_from_pdf(filepath)
    if not extracted_fields: 
        return jsonify({"message": "No fields extracted", "signature": None, "pdfBase64": None}), 200
    result = extract_signatures_and_verify(filepath)
    print(result)
    
    encoded_pdf = base64.b64encode(file_bytes).decode("utf-8")

    return jsonify({
        "message": extracted_fields or "No fields extracted",
        "signature": result,
        "pdfBase64": encoded_pdf
    }), 200
    


if __name__ == "__main__":
    app.run(debug=True, port=5000)
