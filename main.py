from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend


print("=" * 60)
print("Task 2A: Generate ECC Keys")
print("=" * 60)

# Generate private key using prime256v1 curve (also known as secp256r1 or NIST P-256)
private_key = ec.generate_private_key(
    ec.SECP256R1(),  # This is prime256v1
    default_backend()
)

# Derive public key from private key
public_key = private_key.public_key()

# Save private key to file
private_pem = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
)

with open('ecc_private_key.pem', 'wb') as f:
    f.write(private_pem)
print("✓ Private key saved to: ecc_private_key.pem")

# Save public key to file
public_pem = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

with open('ecc_public_key.pem', 'wb') as f:
    f.write(public_pem)
print("✓ Public key saved to: ecc_public_key.pem")

print("\nPrivate Key (first 100 chars):")
print(private_pem.decode()[:100] + "...")
print("\nPublic Key:")
print(public_pem.decode())

print("\n" + "=" * 60)
print("Task 2B: Sign and Verify a Message")
print("=" * 60)

# Create ecc.txt with the specified message
message = "Elliptic Curves are efficient."
with open('ecc.txt', 'w') as f:
    f.write(message)
print(f"✓ Created ecc.txt with message: '{message}'")

# Read the message from file
with open('ecc.txt', 'r') as f:
    message_to_sign = f.read()

# Sign the message with private key
signature = private_key.sign(
    message_to_sign.encode(),
    ec.ECDSA(hashes.SHA256())
)
print(f"\n✓ Message signed successfully")
print(f"Signature (hex): {signature.hex()[:80]}...")
print(f"Signature length: {len(signature)} bytes")

# Save signature to file
with open('ecc_signature.bin', 'wb') as f:
    f.write(signature)
print("✓ Signature saved to: ecc_signature.bin")

# Verify the signature using public key
try:
    public_key.verify(
        signature,
        message_to_sign.encode(),
        ec.ECDSA(hashes.SHA256())
    )
    print("\n" + "=" * 60)
    print("✓ SIGNATURE VERIFICATION SUCCESSFUL!")
    print("=" * 60)
    print("The signature is valid and the message is authentic.")
except Exception as e:
    print("\n✗ SIGNATURE VERIFICATION FAILED!")
    print(f"Error: {e}")

# Demonstrate failed verification with tampered message
print("\n" + "=" * 60)
print("Testing with Tampered Message (Should Fail)")
print("=" * 60)

tampered_message = "Elliptic Curves are NOT efficient."
try:
    public_key.verify(
        signature,
        tampered_message.encode(),
        ec.ECDSA(hashes.SHA256())
    )
    print("✓ Signature verified (unexpected!)")
except Exception as e:
    print("✗ Verification failed as expected - message was tampered")
    print(f"   This confirms the signature verification is working correctly!")

print("\n" + "=" * 60)
print("Summary of Generated Files:")
print("=" * 60)
print("1. ecc_private_key.pem - Private key (KEEP SECRET!)")
print("2. ecc_public_key.pem  - Public key (can be shared)")
print("3. ecc.txt             - Original message")
print("4. ecc_signature.bin   - Digital signature")
print("=" * 60)
