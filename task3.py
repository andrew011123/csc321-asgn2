import re
import shutil
import subprocess
from dataclasses import dataclass
import os
import argparse

import matplotlib.pyplot as plt


AES_BLOCK_SIZES = [16, 64, 256, 1024, 8192, 16384]
DEFAULT_SECONDS = 1


@dataclass(frozen=True)
class SpeedRunResult:
    output: str
    used_openssl: bool
    openssl_path: str | None


def find_openssl_executable() -> str | None:
    on_path = shutil.which("openssl")
    if on_path:
        return on_path

    candidates = [
        r"C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe",
        r"C:\\Program Files (x86)\\OpenSSL-Win32\\bin\\openssl.exe",
        r"C:\\Program Files\\Git\\usr\\bin\\openssl.exe",
        r"C:\\Program Files\\Git\\mingw64\\bin\\openssl.exe",
    ]
    for path in candidates:
        if path and shutil.which(path):
            return path
        if path and os.path.exists(path):
            return path
    return None


def run_openssl_speed(args: list[str], timeout: int = 120) -> SpeedRunResult:
    openssl_path = find_openssl_executable()
    if not openssl_path:
        return SpeedRunResult(output="", used_openssl=False, openssl_path=None)

    try:
        r = subprocess.run(
            [openssl_path, "speed", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        return SpeedRunResult(output="", used_openssl=False, openssl_path=None)

    stdout = r.stdout or ""
    stderr = r.stderr or ""
    combined = stdout + ("\n" + stderr if stderr else "")
    return SpeedRunResult(output=combined, used_openssl=True, openssl_path=openssl_path)


def run_openssl_speed_aes(seconds: int) -> SpeedRunResult:
    # Keep runtime reasonable and consistent across machines.
    return run_openssl_speed(["-seconds", str(seconds), "aes"], timeout=max(60, seconds * 20))

def run_openssl_speed_rsa(seconds: int) -> SpeedRunResult:
    # Limit RSA key sizes to the common set expected in coursework to avoid
    # multi-minute runs (OpenSSL may benchmark very large keys by default).
    return run_openssl_speed(
        [
            "-seconds",
            str(seconds),
            "rsa512",
            "rsa1024",
            "rsa2048",
            "rsa3072",
            "rsa4096",
        ],
        timeout=max(120, seconds * 60),
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run OpenSSL speed tests for AES and RSA and generate performance plots. "
            "Use --seconds to trade off runtime vs stability."
        )
    )
    parser.add_argument(
        "--seconds",
        type=int,
        default=DEFAULT_SECONDS,
        help="Seconds per OpenSSL benchmark (default: 1).",
    )
    return parser.parse_args()


def parse_openssl_speed_aes(output: str) -> dict | None:
    if not output:
        return None

    data: dict[str, object] = {"block_sizes": AES_BLOCK_SIZES}

    # OpenSSL 3.x table looks like:
    # aes-128-cbc  287068.38k  311261.38k ...  317190.11k
    for key_size in (128, 192, 256):
        match = re.search(
            rf"^\s*aes-{key_size}-cbc\s+(.+)$",
            output,
            flags=re.IGNORECASE | re.MULTILINE,
        )
        if not match:
            continue

        row = match.group(1)
        values = re.findall(r"(\d+(?:\.\d+)?)k", row, flags=re.IGNORECASE)
        if len(values) != len(AES_BLOCK_SIZES):
            continue

        data[f"aes-{key_size}"] = [float(v) for v in values]

    if not all(k in data for k in ("aes-128", "aes-192", "aes-256")):
        return None
    return data


def parse_openssl_speed_rsa(output: str) -> dict | None:
    if not output:
        return None

    key_sizes: list[int] = []
    sign_s: list[float] = []
    verify_s: list[float] = []
    encrypt_s: list[float] = []
    decrypt_s: list[float] = []

    # OpenSSL 3.x table row ends with: sign/s verify/s encr./s decr./s
    row_re = re.compile(
        r"^\s*rsa\s+(\d+)\s+bits\s+.*?\s(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s*$",
        flags=re.IGNORECASE | re.MULTILINE,
    )

    for m in row_re.finditer(output):
        key_sizes.append(int(m.group(1)))
        sign_s.append(float(m.group(2)))
        verify_s.append(float(m.group(3)))
        encrypt_s.append(float(m.group(4)))
        decrypt_s.append(float(m.group(5)))

    if not key_sizes:
        return None

    sign_bytes = [s * (k // 8) for s, k in zip(sign_s, key_sizes)]
    verify_bytes = [v * (k // 8) for v, k in zip(verify_s, key_sizes)]
    encrypt_bytes = [e * (k // 8) for e, k in zip(encrypt_s, key_sizes)]
    decrypt_bytes = [d * (k // 8) for d, k in zip(decrypt_s, key_sizes)]

    return {
        "key_sizes": key_sizes,
        "sign": sign_bytes,
        "verify": verify_bytes,
        "encrypt": encrypt_bytes,
        "decrypt": decrypt_bytes,
    }

def create_sample_aes_data():
    block_sizes = [16, 64, 256, 1024, 8192, 16384]
    
    aes_128 = [450000, 850000, 1200000, 1400000, 1500000, 1520000]
    aes_192 = [380000, 720000, 1000000, 1200000, 1280000, 1300000]
    aes_256 = [340000, 650000, 900000, 1080000, 1150000, 1170000]
    
    return {
        'block_sizes': block_sizes,
        'aes-128': aes_128,
        'aes-192': aes_192,
        'aes-256': aes_256
    }

def create_sample_rsa_data():
    key_sizes = [512, 1024, 2048, 3072, 4096]
    
    sign = [15000, 4500, 850, 220, 95]
    verify = [180000, 85000, 28000, 13000, 7500]
    encrypt = [170000, 82000, 27000, 12500, 7200]
    decrypt = [14500, 4400, 840, 215, 93]
    
    sign_bytes = [s * (k // 8) for s, k in zip(sign, key_sizes)]
    verify_bytes = [v * (k // 8) for v, k in zip(verify, key_sizes)]
    encrypt_bytes = [e * (k // 8) for e, k in zip(encrypt, key_sizes)]
    decrypt_bytes = [d * (k // 8) for d, k in zip(decrypt, key_sizes)]
    
    return {
        'key_sizes': key_sizes,
        'sign': sign_bytes,
        'verify': verify_bytes,
        'encrypt': encrypt_bytes,
        'decrypt': decrypt_bytes
    }

def plot_aes_performance(data):
    plt.figure(figsize=(10, 6))
    
    block_sizes = data['block_sizes']
    
    plt.plot(block_sizes, data['aes-128'], 'o-', label='AES-128', linewidth=2, markersize=8)
    plt.plot(block_sizes, data['aes-192'], 's-', label='AES-192', linewidth=2, markersize=8)
    plt.plot(block_sizes, data['aes-256'], '^-', label='AES-256', linewidth=2, markersize=8)
    
    plt.xlabel('Block Size (bytes)', fontsize=12)
    plt.ylabel('Throughput (KB/sec)', fontsize=12)
    plt.title('AES Performance: Block Size vs Throughput', fontsize=14, fontweight='bold')
    plt.legend(fontsize=11)
    plt.grid(True, alpha=0.3)
    plt.xscale('log')
    plt.tight_layout()
    plt.savefig('aes_performance.png', dpi=300, bbox_inches='tight')
    print("AES performance plot saved as 'aes_performance.png'")
    plt.close()

def plot_rsa_performance(data):
    plt.figure(figsize=(12, 6))
    
    key_sizes = data['key_sizes']
    
    plt.plot(key_sizes, data['sign'], 'o-', label='Sign', linewidth=2, markersize=8)
    plt.plot(key_sizes, data['verify'], 's-', label='Verify', linewidth=2, markersize=8)
    plt.plot(key_sizes, data['encrypt'], '^-', label='Encrypt', linewidth=2, markersize=8)
    plt.plot(key_sizes, data['decrypt'], 'd-', label='Decrypt', linewidth=2, markersize=8)
    
    plt.xlabel('RSA Key Size (bits)', fontsize=12)
    plt.ylabel('Throughput (bytes/sec)', fontsize=12)
    plt.title('RSA Performance: Key Size vs Throughput', fontsize=14, fontweight='bold')
    plt.legend(fontsize=11)
    plt.grid(True, alpha=0.3)
    plt.yscale('log')
    plt.tight_layout()
    plt.savefig('rsa_performance.png', dpi=300, bbox_inches='tight')
    print("RSA performance plot saved as 'rsa_performance.png'")
    plt.close()

def main():
    args = parse_args()
    seconds = max(1, int(args.seconds))

    aes_run = run_openssl_speed_aes(seconds)
    rsa_run = run_openssl_speed_rsa(seconds)

    aes_data = parse_openssl_speed_aes(aes_run.output)
    rsa_data = parse_openssl_speed_rsa(rsa_run.output)

    used_sample = False
    if aes_data is None or rsa_data is None:
        used_sample = True
        print("OpenSSL speed parsing failed or OpenSSL not found; using sample data")
        aes_data = create_sample_aes_data()
        rsa_data = create_sample_rsa_data()
    else:
        # Helpful hint for Windows users where OpenSSL often comes from Git for Windows.
        if aes_run.openssl_path:
            print(f"Using OpenSSL at: {aes_run.openssl_path}")
        print(f"Benchmark duration: {seconds}s per test")
    
    plot_aes_performance(aes_data)
    plot_rsa_performance(rsa_data)
    
    print("\nPERFORMANCE SUMMARY")
    print("\nAES Performance (at 8192-byte blocks):")
    print(f"  AES-128: {aes_data['aes-128'][-2]:,} KB/sec")
    print(f"  AES-192: {aes_data['aes-192'][-2]:,} KB/sec")
    print(f"  AES-256: {aes_data['aes-256'][-2]:,} KB/sec")
    
    if 2048 in rsa_data["key_sizes"]:
        print("\nRSA Performance (2048-bit key):")
        idx = rsa_data["key_sizes"].index(2048)
        print(f"  Sign:    {rsa_data['sign'][idx]:,} bytes/sec")
        print(f"  Verify:  {rsa_data['verify'][idx]:,} bytes/sec")
        print(f"  Encrypt: {rsa_data['encrypt'][idx]:,} bytes/sec")
        print(f"  Decrypt: {rsa_data['decrypt'][idx]:,} bytes/sec")
    else:
        print("\nRSA Performance: (2048-bit key not present in output)")
    
    print("\nPlots saved: aes_performance.png, rsa_performance.png")
    if used_sample:
        print("NOTE: These plots use sample data, not measured results.")

if __name__ == "__main__":
    main()