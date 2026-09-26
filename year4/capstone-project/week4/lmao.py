import re

def rc4_decrypt(key: bytes, data: bytes) -> bytes:
    # Key-Scheduling Algorithm (KSA)
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    
    # Pseudo-Random Generation Algorithm (PRGA)
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        
        keystream_byte = S[(S[i] + S[j]) % 256]
        out.append(byte ^ keystream_byte)
        
    return bytes(out)

def parse_ida_dump(dump_str: str) -> bytes:
    """Parses raw IDA Pro array dumps (including 'dup' macros) into raw bytes."""
    # Remove the variable name and address prefixes
    clean_str = re.sub(r'^[^\s]*\s+db\s+', '', dump_str, flags=re.MULTILINE)
    
    out = bytearray()
    # Split everything by commas or newlines
    tokens = re.split(r'[,\n]', clean_str)
    
    for token in tokens:
        token = token.strip()
        
        # Skip empty tokens or comments
        if not token or token.startswith(';'):
            continue
            
        # Extract comments inline if they exist
        token = token.split(';')[0].strip()
            
        # Handle duplicate macros like "2 dup(4Ah)"
        dup_match = re.match(r'(\d+)\s*dup\(([^)]+)\)', token)
        if dup_match:
            count = int(dup_match.group(1))
            val_str = dup_match.group(2).rstrip('h')
            val = int(val_str, 16)
            out.extend([val] * count)
            continue
            
        # Handle standard hex (e.g., "0F7h" or "1")
        val_str = token.rstrip('h')
        out.append(int(val_str, 16))
            
    return bytes(out)

# The raw output dumped from IDA
ida_hex_dump = """
byte_14001A360  db 0F7h, 53h, 0CCh, 8Bh, 0DAh, 78h, 28h, 45h, 54h, 0FEh
.rdata:000000014001A360                                         ; DATA XREF: sus+3E↑o
.rdata:000000014001A36A                 db 1, 0AEh, 0E7h, 0D4h, 0F4h, 27h, 17h, 0B3h, 58h, 4Fh
.rdata:000000014001A374                 db 7, 2, 6Ah, 1Dh, 66h, 0A6h, 44h, 0ECh, 0AEh, 6Fh, 47h
.rdata:000000014001A37F                 db 7Ah, 7Eh, 37h, 0D7h, 0AFh, 2 dup(4), 86h, 64h, 0B4h
.rdata:000000014001A389                 db 87h, 5Ah, 0Eh, 0B8h, 8Fh, 78h, 0F1h, 0CEh, 27h, 85h
.rdata:000000014001A393                 db 2Ch, 1Fh, 5, 2 dup(4Ah), 0A1h, 7Ah, 51h, 0D9h, 1Bh
.rdata:000000014001A39D                 db 78h, 0EAh, 0Ah, 71h, 0CEh, 0F5h, 64h, 4Ch, 0A2h, 0AEh
.rdata:000000014001A3A7                 db 71h, 17h, 94h, 2Ah, 54h, 0E8h, 0D4h, 0F0h, 4Bh, 17h
.rdata:000000014001A3B1                 db 70h, 0DFh, 77h, 65h, 3Bh, 0ECh, 37h, 17h, 0F8h, 0E1h
.rdata:000000014001A3BB                 db 7Ah, 47h, 0FDh, 0CDh, 96h, 0D4h, 93h, 27h, 0A6h, 55h
.rdata:000000014001A3C5                 db 0F9h, 0A0h, 5Ah, 9Fh, 96h, 11h, 3Eh, 37h, 33h, 0D6h
.rdata:000000014001A3CF                 db 2 dup(0B4h), 27h, 4Ch, 0B3h, 3Eh, 0ADh, 77h, 22h, 8Dh
.rdata:000000014001A3D9                 db 95h, 9Eh, 4Ch, 96h, 0F8h, 0B2h, 0EAh, 34h, 94h, 96h
.rdata:000000014001A3E3                 db 0D8h, 4Bh, 0C6h, 48h, 61h, 7Ah, 17h, 9Eh, 42h, 4Ch
.rdata:000000014001A3ED                 db 0EDh, 0CEh, 0ECh, 62h, 8Ch, 41h, 0B9h, 0FAh, 43h, 36h
.rdata:000000014001A3F7                 db 13h, 22h, 0A9h, 19h, 0ABh, 0E8h, 41h, 0BCh, 1, 89h
.rdata:000000014001A401                 db 92h, 68h, 5Dh, 0CCh, 3Ch, 5Fh, 2Ch, 0F0h, 8Eh, 74h
.rdata:000000014001A40B                 db 93h, 73h, 8Fh, 86h, 0E4h, 0C6h, 7Bh, 3Fh, 75h, 94h
.rdata:000000014001A415                 db 9Ah, 77h, 59h, 37h, 0D3h, 0C3h, 95h, 9, 8Ah, 87h, 0F5h
.rdata:000000014001A420                 db 0F4h, 23h, 9Ah, 0D5h, 63h, 62h, 0FBh, 35h, 0BBh, 26h
.rdata:000000014001A42A                 db 0D3h, 0F8h, 0E0h, 0C1h, 8Bh, 9Bh, 31h, 0A2h, 0DFh, 30h
.rdata:000000014001A434                 db 75h, 0A5h, 9, 4Fh, 80h, 71h, 0E5h, 0CBh, 5Eh, 2Dh, 7Bh
.rdata:000000014001A43F                 db 0Dh, 9, 0C1h, 8Ch, 0B6h, 2Ah, 0F5h, 98h, 15h, 9Ch, 0DDh
.rdata:000000014001A44A                 db 0B8h, 0D7h, 16h, 0Eh, 0F4h, 0CCh, 65h, 51h, 5, 0E0h
.rdata:000000014001A454                 db 0FDh, 0C9h, 5Bh, 97h, 4Dh, 7Eh, 0A6h, 0A3h, 0F0h, 0EFh
.rdata:000000014001A45E                 db 59h, 1Eh, 56h, 97h, 47h, 11h, 0F4h, 25h, 86h, 7Eh, 0BDh
.rdata:000000014001A469                 db 0D4h, 0B7h, 0B6h, 5Bh, 0A9h, 7Bh, 48h, 90h, 0F1h, 63h
.rdata:000000014001A473                 db 9Fh, 0D7h, 55h, 0A5h, 68h, 5Ch, 0ECh, 49h, 0F3h, 0DFh
.rdata:000000014001A47D                 db 1Ch, 0Ch, 0C4h, 7Fh, 0C9h, 7Eh, 9Ah, 26h, 48h, 4Ah
.rdata:000000014001A487                 db 8Dh, 24h, 0D2h, 0EDh, 75h, 0FDh, 0E1h, 0C2h, 7Dh, 0F2h
.rdata:000000014001A491                 db 34h, 4Ch, 0EDh, 0FAh, 88h, 87h, 49h, 0A3h, 0C6h, 33h
.rdata:000000014001A49B                 db 76h, 0C7h, 0B3h, 9Bh, 44h, 0BFh, 2Ah, 0F5h, 0FEh, 74h
.rdata:000000014001A4A5                 db 5Bh, 4Fh, 0E1h, 72h, 0AFh, 98h, 2Dh, 0D8h, 13h, 0FBh
.rdata:000000014001A4AF                 db 0B7h, 0, 59h, 6Ah, 54h, 30h, 1Eh, 92h, 3Eh, 3Ah, 0D0h
.rdata:000000014001A4BA                 db 3Bh, 3, 0DAh, 6Bh, 5Dh, 0DBh, 0FFh, 64h, 0F6h, 0A3h
.rdata:000000014001A4C4                 db 0A2h, 0A0h, 0C8h, 8Ch, 0C3h, 0A5h, 0CAh, 0E5h, 46h
.rdata:000000014001A4CD                 db 5, 0C1h, 0EDh, 0A9h, 0F9h, 0FCh, 0A9h, 0E8h, 6Ch, 0A3h
.rdata:000000014001A4D7                 db 0F2h, 69h, 1Bh, 0E5h, 0B4h, 1Fh, 86h, 0ECh, 83h, 0
.rdata:000000014001A4E1                 db 6Fh, 0E5h, 2Eh, 5Ah, 1Dh, 85h, 9, 3Dh, 1Ah, 50h, 5Eh
.rdata:000000014001A4EC                 db 72h, 94h, 0D1h, 0C3h, 0F0h, 0A0h, 66h, 5Dh, 70h, 8Bh
.rdata:000000014001A4F6                 db 7, 2 dup(4Dh), 17h, 0F9h, 1, 82h, 0A6h, 0CFh, 0EEh
.rdata:000000014001A500                 db 0A0h, 0Ah, 0E6h, 0B1h, 8Ah, 3Ch, 0, 89h, 0Fh, 0E5h
.rdata:000000014001A50A                 db 0F8h, 68h, 6, 0DDh, 54h, 0D2h, 20h, 76h, 51h, 0F9h
.rdata:000000014001A514                 db 0E0h, 0D4h, 3Ah, 55h, 16h, 1Fh, 0F1h, 31h, 0C5h, 45h
.rdata:000000014001A51E                 db 0FBh, 0ECh, 0E2h, 0CFh, 8Ah, 0E4h, 0BFh, 0E5h, 0A8h
.rdata:000000014001A527                 db 0D4h, 0FBh, 0A6h, 2Bh, 32h, 6Bh, 6, 25h, 0D8h, 19h
.rdata:000000014001A531                 db 81h, 6Dh, 4Ch, 0E7h, 80h, 0F6h, 34h, 93h, 90h, 0E6h
.rdata:000000014001A53B                 db 0E7h, 0F5h, 0CEh, 0DCh, 8Ah, 38h, 0BDh, 0F4h, 0F0h
.rdata:000000014001A544                 db 50h, 30h, 8Eh, 56h, 33h, 0BAh, 0E2h, 39h, 1Fh, 0A3h
.rdata:000000014001A54E                 db 39h, 61h, 0B2h, 0E0h, 23h, 74h, 0DEh, 0E3h, 2Ch, 0ACh
.rdata:000000014001A558                 db 1, 75h, 7Fh, 38h, 65h, 0A9h, 33h, 0E9h, 0D3h, 0DEh
.rdata:000000014001A562                 db 0ADh, 86h, 0D0h, 1Ch, 2Dh, 0AAh, 5Bh, 0A5h, 47h, 0A8h
.rdata:000000014001A56C                 db 0C4h, 0C5h, 54h, 0B8h, 5Ch, 0D7h, 0A9h, 68h, 44h, 5Eh
.rdata:000000014001A576                 db 36h, 7Dh, 8Fh, 0A3h, 5Fh, 0C0h, 0D0h, 2 dup(0ACh), 6Ch
.rdata:000000014001A580                 db 0CAh, 0C1h, 0DAh, 92h, 46h, 8Ch, 2Ah, 0F8h, 0FDh, 0DAh
.rdata:000000014001A58A                 db 3, 3Ch, 99h, 0CCh, 0F3h, 9Fh, 73h, 9Ch, 8Ch, 3Ch, 51h
.rdata:000000014001A595                 db 0D8h, 11h, 4Ah, 0B0h, 0E0h, 80h, 22h, 0EBh, 63h, 3Fh
.rdata:000000014001A59F                 db 17h, 0A4h, 0BFh, 56h, 14h, 4Bh, 0D4h, 9Ah, 0B0h, 48h
.rdata:000000014001A5A9                 db 0CDh, 0F3h, 18h, 29h, 0E2h, 0EDh, 9Ch, 98h, 2 dup(8Dh)
.rdata:000000014001A5B3                 db 8, 0B2h, 6Dh, 0CAh, 0B3h, 0FEh, 38h, 0F1h, 74h, 0C6h
.rdata:000000014001A5BD                 db 0FBh, 3Eh, 87h, 0BBh, 12h, 48h, 0E4h, 2Bh, 0CBh, 8Bh
.rdata:000000014001A5C7                 db 0E5h, 5, 0B7h, 0F4h, 22h, 73h, 4Bh, 0BFh, 1Ch, 8Bh
.rdata:000000014001A5D1                 db 66h, 17h, 0BBh, 0DBh, 8Bh, 0C8h, 0E5h, 7Eh, 0FBh, 43h
.rdata:000000014001A5DB                 db 81h, 0C4h, 4Bh, 2Ah, 0C6h, 0EAh, 86h, 0D7h, 0EDh, 94h
.rdata:000000014001A5E5                 db 0F8h, 0D9h, 64h, 0B1h, 7Ch, 75h, 0Fh, 54h, 0B9h, 98h
.rdata:000000014001A5EF                 db 0CEh, 67h, 5Fh, 4, 9Ah, 48h, 92h, 0FDh, 0DCh, 99h, 93h
.rdata:000000014001A5FA                 db 0FBh, 66h, 8, 0FDh, 0BFh, 0B8h, 27h, 7Ah, 7Dh, 6Bh
.rdata:000000014001A604                 db 0ADh, 0D1h, 0D5h, 8Bh, 78h, 8Eh, 0FCh, 3Ch, 0A9h, 47h
.rdata:000000014001A60E                 db 59h, 0F6h, 0D2h, 0B3h, 0EBh, 42h, 48h, 0D0h, 1Fh, 58h
.rdata:000000014001A618                 db 5, 0B2h, 35h, 0CEh, 12h, 0C6h, 0E8h, 1, 60h, 0C0h, 0E8h
.rdata:000000014001A623                 db 0E1h, 1Ch, 2Bh, 0BEh, 0BBh, 0DAh, 0D1h, 0E9h, 0F4h
.rdata:000000014001A62C                 db 0BBh, 83h, 5Eh, 27h, 79h, 50h, 0EBh, 0B2h, 0B0h, 0CDh
.rdata:000000014001A636                 db 0Ch, 0B4h, 40h, 0Ch, 56h, 27h, 91h, 10h, 45h, 0D9h
.rdata:000000014001A640                 db 5Dh, 0FCh, 97h, 0BBh, 0D2h, 58h, 42h, 0BAh, 5Ch, 27h
.rdata:000000014001A64A                 db 18h, 0AEh, 0EAh, 52h, 4Bh, 0A5h, 7Ch, 52h, 78h, 0E0h
.rdata:000000014001A654                 db 77h, 0DBh, 0D9h, 16h, 4Ah, 1Fh, 27h, 49h, 0B1h, 0E0h
.rdata:000000014001A65E                 db 67h, 0A6h, 26h, 0C3h, 7Dh, 0B8h, 8Bh, 66h, 0ADh, 28h
.rdata:000000014001A668                 db 2Fh, 0A4h, 0Eh, 20h, 0BAh, 0B3h, 0C6h, 0F6h, 0F1h, 17h
.rdata:000000014001A672                 db 2, 0CDh, 4, 71h, 58h, 97h, 0A6h, 84h, 0DBh, 3Bh, 86h
.rdata:000000014001A67D                 db 38h, 9Bh, 25h, 0F6h, 0C8h, 0CFh, 51h, 0FEh, 29h, 0FEh
.rdata:000000014001A687                 db 52h, 22h, 60h, 89h, 4Dh, 2Dh, 9Bh, 0EBh, 0D2h, 5, 56h
.rdata:000000014001A692                 db 2Ch, 68h, 7, 3, 0C8h, 66h, 91h, 0C7h, 86h, 0F6h, 0AEh
.rdata:000000014001A69D                 db 47h, 49h, 56h, 0EDh, 0F1h, 0, 1Eh, 6Ah, 0E9h, 0FBh
.rdata:000000014001A6A7                 db 0FEh, 0A6h, 75h, 0C9h, 5Eh, 70h, 73h, 0FBh, 5Dh, 0A9h
.rdata:000000014001A6B1                 db 99h, 93h, 0B6h, 0ADh, 5Eh, 31h, 97h, 0E4h, 94h, 1Ah
.rdata:000000014001A6BB                 db 0B8h, 0A3h, 0A6h, 28h, 0BDh, 0FBh, 53h, 0EFh, 3Dh, 2Eh
.rdata:000000014001A6C5                 db 48h, 32h, 0F3h, 99h, 0BFh, 4Ah, 0ADh, 65h, 62h, 36h
.rdata:000000014001A6CF                 db 0FFh, 1Ah, 90h, 0Eh, 5Dh, 7Fh, 0E7h, 0E5h, 44h, 0B2h
.rdata:000000014001A6D9                 db 9Eh, 45h, 5Eh, 9Ah, 0Ch, 0E9h, 95h, 4Eh, 15h, 0FBh
.rdata:000000014001A6E3                 db 0BEh, 1Ah, 0A8h, 3Dh, 26h, 48h, 0E7h, 38h, 0, 0Ch, 94h
.rdata:000000014001A6EE                 db 0D7h, 70h, 52h, 0B0h, 0Eh, 0C9h, 7Bh, 0D9h, 0E6h, 6Eh
.rdata:000000014001A6F8                 db 6Fh, 29h, 9Dh, 65h, 87h, 88h, 80h, 1, 77h, 2Eh, 0F7h
.rdata:000000014001A703                 db 57h, 2Ah, 0EDh, 6Ah, 24h, 0Bh, 11h, 97h, 0C8h, 0F7h
.rdata:000000014001A70D                 db 80h, 2Eh, 0BEh, 1Ah, 48h, 0DDh, 96h, 0B5h, 86h, 2, 0F6h
.rdata:000000014001A718                 db 0E9h, 81h, 0A0h, 2Bh, 3Ch, 70h, 0F5h, 10h, 0DDh, 4Dh
.rdata:000000014001A722                 db 2Bh, 16h, 0BBh, 95h, 0F2h, 47h, 86h, 0E4h, 5, 0D1h
.rdata:000000014001A72C                 db 93h, 9Dh, 0E9h, 70h, 0EAh, 4Dh, 0F5h, 0F0h, 16h, 8Ah
.rdata:000000014001A736                 db 83h, 9Dh, 2Bh, 2Eh, 0C4h, 28h, 0B9h, 0DDh, 50h, 0D4h
.rdata:000000014001A740                 db 4Ah, 80h, 3Ah, 0A3h, 0ECh, 3Dh, 2Fh, 0A4h, 0F9h, 7
.rdata:000000014001A74A                 db 4Dh, 0AEh, 2Dh, 0C9h, 95h, 0BFh
"""

key = b"S3cr3tk3y2026"
encrypted_payload = parse_ida_dump(ida_hex_dump)

print(f"Extracted payload size: {len(encrypted_payload)} bytes")

# Decrypt the bytes
decrypted_payload = rc4_decrypt(key, encrypted_payload)

# If it's executable code (shellcode), you'll just want to dump it to a file
with open("decrypted_payload.bin", "wb") as f:
    f.write(decrypted_payload)

print("\n--- First 64 bytes of Decrypted Payload (Hex) ---")
print(decrypted_payload[:64].hex(' '))

print("\n--- Attempting ASCII Decode ---")
# Only printing characters that are printable ASCII to see if there are strings/URLs
ascii_strings = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in decrypted_payload)
print(ascii_strings[:256])