from Crypto.Random import get_random_bytes
from crypto_min import BLOCK_SIZE, cbc_decrypt, cbc_encrypt

KEY = get_random_bytes(16)
IV = get_random_bytes(16)

def submit(user_input):
    encoded_input = user_input.replace(';', '%3B').replace('=', '%3D')
    
    prefix = "userid=456;userdata="
    suffix = ";session-id=31337"
    full_string = prefix + encoded_input + suffix
    
    ciphertext = cbc_encrypt(full_string.encode(), KEY, IV)
    
    return ciphertext

def verify(ciphertext):
    plaintext = cbc_decrypt(ciphertext, KEY, IV)
    plaintext_str = plaintext.decode('latin-1')
    ok = ";admin=true;" in plaintext_str
    print(plaintext_str)
    print(ok)
    return ok

def perform_bit_flipping_attack():
    prefix = "userid=456;userdata="
    filler_len = (-len(prefix)) % BLOCK_SIZE
    user_input = "A" * filler_len + "B" * BLOCK_SIZE
    ct = bytearray(submit(user_input))

    desired = b";admin=true;BBBB"
    prev = BLOCK_SIZE
    for i in range(BLOCK_SIZE):
        ct[prev + i] ^= ord('B') ^ desired[i]

    return verify(bytes(ct))

if __name__ == "__main__":
    verify(submit("normaluser"))
    verify(submit(";admin=true;"))
    perform_bit_flipping_attack()