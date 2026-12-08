import subprocess
from datetime import datetime, timedelta, timezone

def parse_crl_date(date_str):
   # date_str = "22 January 2025 12:34:56"
    date_formats = "%d %B %Y %H:%M:%S"    # 22 January 12:34:56 2025
    try:
        return datetime.strptime(date_str, date_formats)
    except ValueError:
        return None

def checkCRL(cert_pem, crl_pem, signing_time):
    #signing_time = datetime(2025, 1, 25, 10, 10,10)
    if isinstance(signing_time, str):
        signing_time = datetime.strptime(signing_time, "D:%Y%m%d%H%M%SZ")
    cert_serial = subprocess.run(
        ["openssl", "x509", "-in", cert_pem, "-noout", "-serial"],
        capture_output=True, text=True, check=True
    ).stdout.strip().split('=')[1].upper()
    
    #cert_serial = "40000000241C01DB6744F434FFA3" 
    crl_output = subprocess.run(
        ["openssl", "crl", "-in", crl_pem, "-noout", "-text"],
        capture_output=True, text=True, check=True
    ).stdout
    
    revoked = {}
    serial = None
    for line in crl_output.splitlines():
        line = line.strip()
        if line.startswith("Serial Number:"):
            serial = line.split(":")[1].strip().upper()
        elif line.startswith("Revocation Date:") and serial:
            date_str = line.split(":", 1)[1].strip()
            rev_date = parse_crl_date(date_str)
            if rev_date:
                revoked[serial] = rev_date
            serial = None

    if cert_serial in revoked:
        rev_date = revoked[cert_serial]
        if signing_time >= rev_date:
            print(f"{cert_pem} was REVOKED at signing time {signing_time}")
            return "revoked"
        else:
            print(f"{cert_pem} was NOT revoked at signing time {signing_time}")
            return "not_revoked"
    else:
        print(f"{cert_pem} is NOT listed as revoked in CRL")
        return "not_listed"
