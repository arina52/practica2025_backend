import os
import shutil
import subprocess
import time
from pdf_utils import extract_signatures
from cert_chain import fetch_cert_chain, verify_chain, extract_signer_details, extract_chain_details
from root_trust import is_root_trusted
from timestamp import extract_timestamp_token


def extract_signatures_and_verify(pdf_path):
    for folder in ["chain_ca", "crls"]:
        if os.path.exists(folder):
            try:
                shutil.rmtree(folder)
            except PermissionError:
                time.sleep(0.5)
                shutil.rmtree(folder, ignore_errors=True)

    for filename in os.listdir():
        file_path = os.path.join(os.getcwd(), filename)
        if os.path.isfile(file_path) and not filename.endswith(".py"):
            os.remove(file_path)

    trusted_root_folder = os.path.abspath("trusted_root_cas")

    sign_time = extract_signatures(pdf_path)

    verify_integrity = subprocess.run(
        ["openssl", "smime", "-verify", "-in", "sig.p7s", "-inform", "DER", "-content", "pdf_unsigned.pdf", "-noverify"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
    integrity = verify_integrity.returncode == 0

    chain = fetch_cert_chain()

    with open("pkcs7_structure.txt", "w") as f:
        subprocess.run(
            ["openssl", "asn1parse", "-in", "sig.p7s", "-inform", "DER", "-i"],
            stdout=f
        )

    verified, verified_message = verify_chain(chain, sign_time)

    timestamp_valid, timestamp_message = extract_timestamp_token("pkcs7_structure.txt", "timestamp.tst")
    root_verified=is_root_trusted("chain_ca/root.pem", trusted_root_folder)
    result = {
        "signerDetails": extract_signer_details(),
        "integrity": integrity,
        "chain": verified,
        "root": root_verified,
        "timestamp": timestamp_valid,
        "signingTime": sign_time,
        "chainDetails": extract_chain_details(chain) if verified else [],
        "messages": {
            "integrity": "Fișierul este integru" if integrity else "Fișierul nu este integru",
            "chain": verified_message,
            "root": "Certificatul root e de încredere" if root_verified else  "Certificatul root nu e de încredere",
            "timestamp": timestamp_message
        },
    }
    print(sign_time)
    return result
