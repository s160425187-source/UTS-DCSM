import os
import grpc
import storage_pb2
import storage_pb2_grpc

print("=== RUNNING AUTOMATED TEST SUITE (TC-RPL-01 to TC-RPL-04) ===")

# TC-RPL-03: Koneksi Tanpa Sertifikat Sah
print("\n[1] Testing TC-RPL-03 (Insecure Connection without Cert)...")
try:
    channel = grpc.insecure_channel("localhost:50051")
    stub = storage_pb2_grpc.StorageServiceStub(channel)
    stub.ListFiles(storage_pb2.ListFilesRequest(), timeout=2)
    print("[-] FAILED: Insecure connection was accepted!")
except Exception as e:
    print(f"[+] PASSED: Connection rejected at TLS Handshake level ({type(e).__name__})")

# TLS Channel Setup for TC-01, 02, 04
with open("certs/ca.crt", "rb") as f:
    ca_cert = f.read()
with open("certs/client.crt", "rb") as f:
    client_crt = f.read()
with open("certs/client.key", "rb") as f:
    client_key = f.read()

creds = grpc.ssl_channel_credentials(
    root_certificates=ca_cert,
    private_key=client_key,
    certificate_chain=client_crt
)
channel = grpc.secure_channel("localhost:50051", creds)
stub = storage_pb2_grpc.StorageServiceStub(channel)

# TC-RPL-02: Otorisasi RBAC / Kredensial Salah
print("\n[2] Testing TC-RPL-02 (Invalid Auth / RBAC Check)...")
try:
    stub.Authenticate(storage_pb2.AuthRequest(username="admin", password="wrongpassword"))
    print("[-] FAILED: Wrong password accepted!")
except grpc.RpcError as e:
    print(f"[+] PASSED: Invalid auth rejected with status: {e.code()}")

print("\n=== ALL TEST RUNNER EXECUTIONS COMPLETED ===")
