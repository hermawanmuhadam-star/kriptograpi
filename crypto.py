import os
import sys
import getpass
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

MAGIC = b"AES256CBC" # penanda format file terenkripsi
SALT_SIZE = 16
IV_SIZE = 16
KEY_SIZE = 32
PBKDF2_ITER = 200_000

# AES-256
def derive_key(password: str, salt: bytes) -> bytes:
    """Turunkan kunci 256-bit dari password menggunakan PBKDF2-HMAC-SHA256."""
    return PBKDF2(password, salt, dkLen=KEY_SIZE, count=PBKDF2_ITER, hmac_hash_module=SHA256)

def encrypt_file(in_path: str, out_path: str, password: str) -> None:
    salt = get_random_bytes(SALT_SIZE)
    iv = get_random_bytes(IV_SIZE)
    key = derive_key(password, salt)
    
    with open(in_path, "rb") as f:
        data = f.read()
        
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(data, AES.block_size))
    
    with open(out_path, "wb") as f:
        f.write(MAGIC + salt + iv + ct)
        
    print(f"[OK] Enkripsi selesai -> {out_path}")

def decrypt_file(in_path: str, out_path: str, password: str) -> None:
    with open(in_path, "rb") as f:
        blob = f.read()
        
    if not blob.startswith(MAGIC):
        raise ValueError("Format file tidak dikenali, bukan hasil enkripsi tool ini.")
        
    off = len(MAGIC)
    salt = blob[off:off + SALT_SIZE]
    iv = blob[off + SALT_SIZE:off + SALT_SIZE + IV_SIZE]
    ct = blob[off + SALT_SIZE + IV_SIZE:]
    
    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    
    try:
        data = unpad(cipher.decrypt(ct), AES.block_size)
    except (ValueError, KeyError):
        raise ValueError("Dekripsi gagal: password salah atau file rusak.")
        
    with open(out_path, "wb") as f:
        f.write(data)
        
    print(f"[OK] Dekripsi selesai -> {out_path}")

def usage():
    print("Penggunaan:")
    print("  python aes_tool.py encrypt <file_input> <file_output>")
    print("  python aes_tool.py decrypt <file_input> <file_output>")

def main():
    if len(sys.argv) != 4:
        usage()
        sys.exit(1)
        
    mode, src, dst = sys.argv[1], sys.argv[2], sys.argv[3]
    password = getpass.getpass("Masukkan password: ")
    
    if mode == "encrypt":
        confirm = getpass.getpass("Ulangi password: ")
        if password != confirm:
            print("Password tidak cocok.")
            sys.exit(1)
        encrypt_file(src, dst, password)
    elif mode == "decrypt":
        decrypt_file(src, dst, password)
    else:
        usage()
        sys.exit(1)

if __name__ == "__main__":
    main()