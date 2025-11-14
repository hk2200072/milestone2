import random
import hashlib
import math

# Modular math helpers
def modexp(base, exp, mod):
    result = 1
    base = base % mod
    while exp > 0:
        if exp % 2 == 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp = exp // 2
    return result

def modinv(a, m):
    # Extended Euclidean algorithm
    original = m
    x0 = 1
    x1 = 0
    if m == 1:
        return 0
    while a > 1:
        q = a // m
        temp = m
        m = a % m
        a = temp
        temp = x1
        x1 = x0 - q * x1
        x0 = temp
    if x0 < 0:
        x0 = x0 + original
    return x0

def gcd(a, b):
    while b:
        a, b = b, a % b
    return a

# Key generation
def generate_keys():
    p = 30803
    g = 2
    x = random.randint(2, p - 2)
    y = modexp(g, x, p)
    public_key = (p, g, y)
    private_key = x
    return public_key, private_key

# ElGamal encryption and decryption
def encrypt_message(message, public_key):
    p, g, y = public_key
    ciphertext = []
    for ch in message:
        m = ord(ch)
        k = random.randint(2, p - 2)
        a = modexp(g, k, p)
        b = (modexp(y, k, p) * m) % p
        ciphertext.append((a, b))
    return ciphertext

def decrypt_message(ciphertext, private_key, p):
    decrypted = ""
    for a, b in ciphertext:
        s = modexp(a, private_key, p)
        s_inv = modinv(s, p)
        m = (b * s_inv) % p
        decrypted += chr(m)
    return decrypted

# Digital signature
def sign_message(message, private_key, p, g):
    H = int(hashlib.sha256(message.encode()).hexdigest(), 16)
    phi = p - 1
    while True:
        k = random.randint(2, phi - 1)
        if gcd(k, phi) == 1:
            break
    r = modexp(g, k, p)
    k_inv = modinv(k, phi)
    s = ((H - private_key * r) * k_inv) % phi
    return r, s

def verify_signature(message, signature, public_key):
    p, g, y = public_key
    r, s = signature
    if r <= 0 or r >= p:
        return False
    H = int(hashlib.sha256(message.encode()).hexdigest(), 16)
    left = (modexp(y, r, p) * modexp(r, s, p)) % p
    right = modexp(g, H, p)
    return left == right

def main():
    # Read from input.txt
    with open("input.txt", "r", encoding="utf8") as f:
        message = f.read()

    # Generate keys
    public_key, private_key = generate_keys()
    p, g, y = public_key

    print("Public key:", public_key)
    print("Private key:", private_key)

    # Digital signature
    print("\nSigning message")
    signature = sign_message(message, private_key, p, g)
    print("Signature:", signature)

    # Verification
    print("\nVerifying signature")
    verified = verify_signature(message, signature, public_key)
    print("Signature valid:", verified)

    # Encryption
    print("\nEncrypting message")
    ciphertext = encrypt_message(message, public_key)
    print("Ciphertext pairs:", ciphertext)

    # Decryption
    print("\nDecrypting message")
    decrypted = decrypt_message(ciphertext, private_key, p)
    print("Decrypted:", decrypted)

    # Save decrypted message
    with open("decrypted.txt", "w", encoding="utf8") as f:
        f.write(decrypted)

    print("\nDecrypted text written to decrypted.txt")

if __name__ == "__main__":
    main()
