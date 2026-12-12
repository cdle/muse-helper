"""独立参考生成器；只使用公开、固定的假数据，不访问网络。"""
import base64
import hashlib
import json
import struct
from pathlib import Path
from nacl.bindings import crypto_scalarmult_base, crypto_box
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
recipient_secret = bytes(range(32))
ephemeral_secret = bytes(range(64, 96))
aes_key = bytes(range(32, 64))
public = crypto_scalarmult_base(recipient_secret)
ephemeral_public = crypto_scalarmult_base(ephemeral_secret)
nonce = hashlib.blake2b(ephemeral_public + public, digest_size=24).digest()
sealed = ephemeral_public + crypto_box(aes_key, nonce, public, ephemeral_secret)
ts = '1700000000'
password = 'spike-only-password'
ct = AESGCM(aes_key).encrypt(bytes(12), password.encode(), ts.encode())
raw = bytes([1, 7]) + struct.pack('<H', len(sealed)) + sealed + ct[-16:] + ct[:-16]
result = dict(description='公开固定假数据；PyNaCl/libsodium + cryptography 独立生成',
              public_key=public.hex(), recipient_secret=recipient_secret.hex(),
              random=(aes_key + ephemeral_secret).hex(), input_text=password,
              timestamp=int(ts), key_id=7,
              envelope='#PWD_BROWSER:5:' + ts + ':' + base64.b64encode(raw).decode())
Path('testdata/envelope.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
print('生成 testdata/envelope.json；固定假数据，未输出信封或密钥')
