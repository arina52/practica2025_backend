from PyPDF2 import PdfReader
import re
from datetime import datetime, timedelta, timezone


def get_pdf_bytes(pdf_path):
    with open(pdf_path, "rb") as f:
        return f.read()


def extract_signatures(pdf_path) -> datetime | None:
    reader = PdfReader(pdf_path, strict=False)
    pdf_bytes = get_pdf_bytes(pdf_path)

    def parse_sig(sig_obj):
        sig = sig_obj.get_object()
        array = sig.get("/ByteRange")
        dt = None

        sign_time = sig.get("/M")
        if sign_time:
            try:
                dt = datetime.strptime(sign_time, "D:%Y%m%d%H%M%SZ")
                dt = dt.replace(tzinfo=timezone.utc)
            except ValueError:
                match = re.match(r"D:(\d{14})([+-])(\d{2})'(\d{2})'", sign_time)
                if match:
                    dt_str, sign, hours, minutes = match.groups()
                    dt = datetime.strptime(dt_str, "%Y%m%d%H%M%S")
                    offset = timedelta(hours=int(hours), minutes=int(minutes))
                    if sign == '-':
                        offset = -offset
                    dt = dt.replace(tzinfo=timezone(offset))

        # Extract unsigned PDF (optional)
        with open("pdf_unsigned.pdf", "wb") as f:
            if pdf_bytes and array and len(array) == 4:
                f.write(pdf_bytes[array[0]:array[0]+array[1]])
                f.write(pdf_bytes[array[2]:array[2]+array[3]])

        # Extract signature bytes (optional)
        sig_start = array[0] + array[1]
        sig_end = array[2]
        sig_stream = pdf_bytes[sig_start+1:sig_end-1]
        sig_bytes = bytes.fromhex(sig_stream.decode('ascii').replace('\n','').replace(' ', ''))
        with open("sig.p7s", "wb") as f:
            f.write(sig_bytes)

        return dt

    # Check AcroForm fields
    if "/AcroForm" in reader.trailer["/Root"]:
        acroform = reader.trailer["/Root"]["/AcroForm"]
        fields = acroform.get("/Fields", [])
        for f in fields:
            field = f.get_object()
            if field.get("/FT") == "/Sig" and field.get("/V"):
                return parse_sig(field["/V"])

    # Check annotations
    for page in reader.pages:
        annots = page.get("/Annots", [])
        for a in annots:
            annot = a.get_object()
            if annot.get("/FT") == "/Sig" and annot.get("/V"):
                return parse_sig(annot["/V"])

    return None
