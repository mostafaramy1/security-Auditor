import json
import base64
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad

def encrypt_audit_report(report_data: dict, key: str) -> str:
    # تحويل نتائج الفحص (Dictionary) لنص JSON
    plain_text = json.dumps(report_data, indent=2)
    
    # مفتاح DES لازم يكون 8 بايت بالظبط
    key_bytes = key.encode('utf-8')[:8].ljust(8, b'\0')
    
    # التشفير بوضع CBC مع IV عشوائي
    cipher = DES.new(key_bytes, DES.MODE_CBC)
    padded_bytes = pad(plain_text.encode('utf-8'), DES.block_size)
    encrypted_bytes = cipher.encrypt(padded_bytes)
    
    # دمج الـ IV مع البيانات المشفرة وتحويلهم لـ Base64
    combined = cipher.iv + encrypted_bytes
    return base64.b64encode(combined).decode('utf-8')

def decrypt_audit_report(encrypted_b64: str, key: str):
    try:
        key_bytes = key.encode('utf-8')[:8].ljust(8, b'\0')
        raw_data = base64.b64decode(encrypted_b64.strip())
        
        # فصل أول 8 بايت (IV) عن النص المشفر
        iv = raw_data[:8]
        encrypted_bytes = raw_data[8:]
        
        cipher = DES.new(key_bytes, DES.MODE_CBC, iv=iv)
        decrypted_padded = cipher.decrypt(encrypted_bytes)
        plain_text = unpad(decrypted_padded, DES.block_size).decode('utf-8')
        
        # إرجاع البيانات كـ Dictionary لعرضها بشكل منظم
        return json.loads(plain_text), None
    except Exception:
        return None, "Decryption failed: Wrong 8-character key or corrupted file!"