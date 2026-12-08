import subprocess
import os

def get_fingerprint(pem_path):
    result = subprocess.run([
        "openssl", "x509", "-in", pem_path, "-noout", "-fingerprint", "-sha256"
    ], capture_output=True, text=True, check=True)
    return result.stdout.strip().split('=')[1].replace(':', '')

def is_root_trusted(root_pem_path, trusted_ca_folder):
    root_fp = get_fingerprint(root_pem_path)
    for ca_file in os.listdir(trusted_ca_folder):
        if not ca_file.lower().endswith(".cer"):
            continue
        ca_path = os.path.join(trusted_ca_folder, ca_file)
        pem_ca_path = ca_path + ".pem"
        subprocess.run([
            "openssl", "x509", "-inform", "DER", "-in", ca_path, "-out", pem_ca_path
        ], check=True)
        ca_fp = get_fingerprint(pem_ca_path)
        os.remove(pem_ca_path)
        if root_fp == ca_fp:
            return True
    return False
