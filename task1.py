from Crypto.Random import get_random_bytes
from crypto_min import cbc_encrypt, ecb_encrypt


def encrypt_bmp_file(input_file, output_ecb, output_cbc, header_size: int = 54):
    with open(input_file, 'rb') as f:
        data = f.read()
    
    if header_size not in (54, 138):
        raise ValueError("header_size must be 54 or 138 bytes for this BMP format")
    header = data[:header_size]
    image_data = data[header_size:]
    
    key = get_random_bytes(16)
    iv = get_random_bytes(16)
    
    ecb_ciphertext = ecb_encrypt(image_data, key)
    with open(output_ecb, 'wb') as f:
        f.write(header + ecb_ciphertext)
    
    cbc_ciphertext = cbc_encrypt(image_data, key, iv)
    with open(output_cbc, 'wb') as f:
        f.write(header + cbc_ciphertext)
    
    print(key.hex())
    print(iv.hex())
    
    return key, iv


if __name__ == "__main__":
    encrypt_bmp_file("cp-logo.bmp", "cp-logo_ecb.bmp", "cp-logo_cbc.bmp")
    encrypt_bmp_file("mustang.bmp", "mustang_ecb.bmp", "mustang_cbc.bmp")