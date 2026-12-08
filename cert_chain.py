import subprocess
import re
import os
import shutil
from crl_utils import checkCRL
from cryptography import x509
from cryptography.hazmat.backends import default_backend


def fetch_cert_chain(start_p7s="sig.p7s"):
    chain = []
    signer_pem = "signer.pem"
    subprocess.run([
        "openssl", "pkcs7", "-in", start_p7s, "-inform", "DER",
        "-print_certs", "-out", signer_pem
    ], check=True)
    
    current_cert_pem = signer_pem
    id = 1

    crl_folder = "crls"
    os.makedirs(crl_folder, exist_ok=True)

    while True:
        result = subprocess.run([
            "openssl", "x509", "-in", current_cert_pem,
            "-noout", "-issuer", "-subject", "-serial", "-text"
        ], check=True, capture_output=True, text=True)

        chain.append(current_cert_pem)

        issuer_match = re.search(r"Issuer: (.+)", result.stdout)
        subject_match = re.search(r"Subject: (.+)", result.stdout)

        if not issuer_match or not subject_match:
            break

        issuer = issuer_match.group(1).strip()
        subject = subject_match.group(1).strip()

        if issuer == subject:
            break

        url_match = re.search(r"CA Issuers\s*-\s*URI:(\S+)", result.stdout)
        if not url_match:
            break
        url = url_match.group(1)
        der_file = f"intermediate_{id}.der"
        pem_file = f"intermediate_{id}.pem"
        subprocess.run(["curl", "-s", "-o", der_file, url], check=True)
        subprocess.run([
            "openssl", "x509", "-inform", "DER",
            "-in", der_file, "-out", pem_file
        ], check=True)

        crl_matches = re.findall(r"CRL Distribution Points:.*?URI:(\S+)", result.stdout, re.DOTALL)
        for crl_url in crl_matches:
            crl_file = os.path.join(crl_folder, os.path.basename(pem_file).replace(".pem", ".crl"))
            subprocess.run(["curl", "-s", "-o", crl_file, crl_url], check=True)

        current_cert_pem = pem_file
        id += 1
    
    for f in os.listdir("."):
        if f.endswith(".der"):
            os.remove(f)
    
    chain_folder = "chain_ca"
    os.makedirs(chain_folder, exist_ok=True)

    for i, f in enumerate(chain):
        if f.endswith(".pem"):
            if i == len(chain) - 1:
                root_path = os.path.join(chain_folder, "root.pem")
                shutil.move(f, root_path)
                chain[i] = "root.pem"
                last_crl = os.path.join(crl_folder, os.path.basename(f).replace(".pem", ".crl"))
                if os.path.exists(last_crl):
                    os.rename(last_crl, os.path.join(crl_folder, "root.crl"))
            else:
                shutil.move(f, os.path.join(chain_folder, f))
    return chain
def verify_chain(chain, sign_time, folder="chain_ca"):
    
    verified = True
    orig_dir = os.getcwd()
    os.chdir(folder)

    signer = chain[0]
    root = chain[-1]
    intermediates = chain[1:-1]

    untrusted = None
    if intermediates:
        untrusted = "intermediates.pem"
        with open(untrusted, "wb") as out:
            for f in intermediates:
                out.write(open(f, "rb").read())

    try:
        cmd = ["openssl", "verify", "-CAfile", root]
        if untrusted:
            cmd += ["-untrusted", untrusted]
        cmd += [signer]
        subprocess.run(cmd, check=True, capture_output=True, text=True)

        status = checkCRL(signer, os.path.join("..", "crls", os.path.basename(chain[1]).replace(".pem", ".crl")), sign_time)
        if status == "revoked":
            msg = f"{signer} era revocat la semnare"
            print(msg)
            return False, msg

        print(f"{signer} OK")

        for child, parent in zip(chain[1:-1], chain[2:]):
            try:
                subprocess.run(["openssl", "verify", "-CAfile", parent, child],
                               check=True, capture_output=True, text=True)
                crl_path = os.path.join("..", "crls", os.path.basename(parent).replace(".pem", ".crl"))
                status = checkCRL(child, crl_path, sign_time)
                if status == "revoked":
                    msg = f"{child} era revocat la semnare"
                    print(msg)
                    return False, msg
                else:
                    print(f"{child} este valid")
            except subprocess.CalledProcessError:
                msg = f"{child} a eșuat verificarea"
                print(msg)
                return False, msg

        try:
            subprocess.run(["openssl", "verify", "-CAfile", root, root],
                           check=True, capture_output=True, text=True)
            print("Certificatul root este valid")
        except subprocess.CalledProcessError:
            msg = "Verificarea certificatului root a eșuat"
            print(msg)
            return False, msg

    finally:
        if untrusted and os.path.exists(untrusted):
            os.remove(untrusted)
        os.chdir(orig_dir)

    return True, "Lanțul de certificate este valid"

def extract_signer_details():
    with open("chain_ca/signer.pem", "rb") as f:
        raw = f.read()

    latin1_text = raw.decode("latin-1")

    match = re.search(r"^subject=(.*)$", latin1_text, re.MULTILINE)

    if not match:
        return {}

    subject_line = match.group(1)

    try:
        subject_line = subject_line.encode("latin-1").decode("utf-8")
    except UnicodeDecodeError:
        pass

    pattern = re.compile(r"(\w+)=([^,]+)")
    fields = {k: v.strip() for k, v in pattern.findall(subject_line)}

    return fields

def name_to_dict(name: x509.Name) -> dict:
    result = {}
    for attr in name:
        if attr.oid._name != "Unknown OID":
            result[attr.oid._name] = attr.value
    return result

def extract_chain_details(chain:list):
    details = []
    chain=chain[1:]
    print(chain)
    for cert in chain:
        cert_path=f"chain_ca/{cert}"
        if not os.path.exists(cert_path):
            continue
        with open(cert_path, "rb") as f:
            cert_data = f.read()
        cert = x509.load_pem_x509_certificate(cert_data, default_backend())
        cert_info = {
            "subject": name_to_dict(cert.subject),
            "serial_number": format(cert.serial_number, 'x'),
            "valid_from": cert.not_valid_before_utc.isoformat(),
            "valid_to": cert.not_valid_after_utc.isoformat(),
        }
        print(cert_info)
        details.append(cert_info)
    return details