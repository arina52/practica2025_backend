import re
import subprocess
import glob
def convert_cer_to_pem(cer_file: str, pem_file="tsa_root.pem"):
    subprocess.run(
        ["openssl", "x509", "-in", cer_file, "-inform", "DER", "-out", pem_file, "-outform", "PEM"],
        check=True
    )
    return pem_file
def find_tsa_root_cert(tsa_cert_file: str, root_ca_folder: str) -> str:
    """Find the root CA certificate that issued the TSA certificate."""
    result = subprocess.run(
        ["openssl", "x509", "-in", tsa_cert_file, "-noout", "-issuer", "-nameopt", "RFC2253"],
        capture_output=True, text=True, check=True
    )
    issuer = result.stdout.strip().replace("issuer=", "")
    
    for cer_file in glob.glob(f"{root_ca_folder}/*.cer"):
        res = subprocess.run(
            ["openssl", "x509", "-in", cer_file, "-noout", "-subject", "-nameopt", "RFC2253"],
            capture_output=True, text=True
        )
        subject = res.stdout.strip().replace("subject=", "")
        if subject == issuer:
            return convert_cer_to_pem(cer_file)

    
    raise FileNotFoundError(f"No root CA found matching TSA issuer: {issuer}")


def extract_timestamp_token(asn1_text_path: str, output_path: str, p7s_path="sig.p7s", root_ca_folder="trusted_root_cas"):
    with open(asn1_text_path, "r") as f:
        lines = f.readlines()

    ts_idx = None
    for i, line in enumerate(lines):
        if "id-smime-aa-timeStampToken" in line:
            ts_idx = i
            break

    if ts_idx is None:
        raise ValueError("No timestamp token found in ASN.1 dump")

    m_next = re.match(r"(\d+):.*hl=(\d+)\s+l=\s*(\d+)", lines[ts_idx + 2].strip())
    if not m_next:
        raise ValueError("Failed to parse length from next line")

    offset_next = int(m_next.group(1))
    hl_next = int(m_next.group(2))
    length_full = int(m_next.group(3))

    start = offset_next
    end = offset_next + hl_next + length_full  

    with open(p7s_path, "rb") as f:
        p7s_bytes = f.read()

    tst_bytes = p7s_bytes[start:end]

    with open(output_path, "wb") as f:
        f.write(tst_bytes)

    subprocess.run(
        ["openssl", "pkcs7", "-in", output_path, "-inform", "DER", "-print_certs", "-out", "tsa.cer"],
        check=True
    )

    tsa_root = find_tsa_root_cert("tsa.cer", root_ca_folder)

    timestamp_info = subprocess.run(
        ["openssl", "ts", "-reply", "-in", output_path, "-token_in", "-text"],
        capture_output=True,
        text=True
    )

    text = timestamp_info.stdout
    block_match = re.search(r"Message data:(.*?)(?=Serial number:)", text, re.S | re.I)
    if not block_match:
        return tst_bytes

    block = block_match.group(1)
    lines = block.splitlines()
    no_offsets = [re.sub(r"^\s*[0-9a-f]{4}\s*-\s*", "", ln) for ln in lines]
    cleaned = " ".join(no_offsets)
    hex_bytes = re.findall(r"[0-9a-f]{2}", cleaned, re.I)
    digest_hex = "".join(hex_bytes)
    print("Digest hex:", digest_hex)

    res = subprocess.run(
        ["openssl", "ts", "-verify", "-in", output_path, "-token_in", "-digest", digest_hex, 
         "-CAfile", tsa_root, "-untrusted", "tsa.cer"],
        capture_output=True, text=True
    )
    print(res)

    if "Verification: OK" in res.stdout:
        mes= "Timestamp token este valid"
        return True, mes
    elif "Verification: FAILED" in res.stdout:
        mes = "Timestamp token nu este valid"
        return False, mes
    else:
        mes = "Verificarea timestamp tokenului a eșuat"
        return False, mes

