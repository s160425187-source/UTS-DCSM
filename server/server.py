import os
import time
import json
import hashlib
import jwt
from concurrent import futures
import grpc

import storage_pb2
import storage_pb2_grpc

SECRET_KEY = "dcsm_super_secret_jwt_key"
STORAGE_DIR = "server/storage"
LOG_FILE = "logs/audit.json"
CHECKSUM_FILE = "server/checksums.json"

USERS_DB = {
    "admin": {"password": "admin123", "role": "admin"},
    "alice": {"password": "user123", "role": "user"}
}

def log_audit(action, username, status, details=""):
    os.makedirs("logs", exist_ok=True)
    log_entry = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "action": action,
        "user": username,
        "status": status,
        "details": details
    }
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(log_entry) + "\n")

def load_checksums():
    if os.path.exists(CHECKSUM_FILE):
        try:
            with open(CHECKSUM_FILE, "r") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}

def save_checksum(filename, checksum):
    data = load_checksums()
    data[filename] = checksum
    os.makedirs(os.path.dirname(CHECKSUM_FILE), exist_ok=True)
    with open(CHECKSUM_FILE, "w") as f:
        json.dump(data, f, indent=2)

def verify_jwt_token(context):
    metadata = dict(context.invocation_metadata())
    token = metadata.get("authorization")
    if not token:
        context.abort(grpc.StatusCode.UNAUTHENTICATED, "Token tidak ditemukan")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return payload
    except jwt.ExpiredSignatureError:
        context.abort(grpc.StatusCode.UNAUTHENTICATED, "Token kedaluwarsa")
    except jwt.InvalidTokenError:
        context.abort(grpc.StatusCode.UNAUTHENTICATED, "Token tidak valid")

class StorageServiceServicer(storage_pb2_grpc.StorageServiceServicer):
    
    def Authenticate(self, request, context):
        user_info = USERS_DB.get(request.username)
        if user_info and user_info["password"] == request.password:
            payload = {
                "sub": request.username,
                "role": user_info["role"],
                "exp": time.time() + 3600
            }
            token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
            log_audit("AUTHENTICATE", request.username, "SUCCESS", f"Role: {user_info['role']}")
            return storage_pb2.AuthResponse(token=token, role=user_info['role'])
        
        log_audit("AUTHENTICATE", request.username, "FAILED", "Kredensial salah")
        context.abort(grpc.StatusCode.UNAUTHENTICATED, "Username atau password salah")

    def UploadFile(self, request, context):
        payload = verify_jwt_token(context)
        username = payload["sub"]

        computed_sha = hashlib.sha256(request.content).hexdigest()
        if computed_sha != request.sha256_checksum:
            log_audit("UPLOAD", username, "FAILED", f"Integritas rusak: {request.filename}")
            return storage_pb2.UploadFileResponse(success=False, message="SHA-256 Mismatch!")

        filepath = os.path.join(STORAGE_DIR, request.filename)
        os.makedirs(STORAGE_DIR, exist_ok=True)
        with open(filepath, "wb") as f:
            f.write(request.content)

        # Simpan checksum asli saat upload
        save_checksum(request.filename, computed_sha)

        log_audit("UPLOAD", username, "SUCCESS", f"File: {request.filename}")
        return storage_pb2.UploadFileResponse(success=True, message="File berhasil diunggah")

    def DownloadFile(self, request, context):
        payload = verify_jwt_token(context)
        username = payload["sub"]
        
        filepath = os.path.join(STORAGE_DIR, request.filename)
        if not os.path.exists(filepath):
            log_audit("DOWNLOAD", username, "FAILED", f"File tidak ditemukan: {request.filename}")
            context.abort(grpc.StatusCode.NOT_FOUND, "File tidak ditemukan")

        with open(filepath, "rb") as f:
            content = f.read()

        computed_sha = hashlib.sha256(content).hexdigest()
        checksums = load_checksums()
        original_sha = checksums.get(request.filename)

        # Verifikasi integritas: Bandingkan isi file saat ini dengan checksum asli
        if original_sha and computed_sha != original_sha:
            log_audit("DOWNLOAD", username, "FAILED", f"TAMPERING DETECTED! File {request.filename} diubah secara ilegal di server.")
            context.abort(grpc.StatusCode.DATA_LOSS, "Integritas berkas terganggu! Berkas di server telah diubah (Tampered).")

        log_audit("DOWNLOAD", username, "SUCCESS", f"File: {request.filename}")
        return storage_pb2.DownloadFileResponse(
            filename=request.filename,
            content=content,
            sha256_checksum=computed_sha
        )

    def ListFiles(self, request, context):
        payload = verify_jwt_token(context)
        username = payload["sub"]

        files = os.listdir(STORAGE_DIR) if os.path.exists(STORAGE_DIR) else []
        log_audit("LIST_FILES", username, "SUCCESS", f"Total file: {len(files)}")
        return storage_pb2.ListFilesResponse(filenames=files)

def serve():
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=10))
    storage_pb2_grpc.add_StorageServiceServicer_to_server(StorageServiceServicer(), server)

    with open("certs/server.key", "rb") as f:
        private_key = f.read()
    with open("certs/server.crt", "rb") as f:
        certificate_chain = f.read()
    with open("certs/ca.crt", "rb") as f:
        root_certificates = f.read()

    server_credentials = grpc.ssl_server_credentials(
        [(private_key, certificate_chain)],
        root_certificates=root_certificates,
        require_client_auth=True
    )

    server.add_secure_port("[::]:50051", server_credentials)
    print("Server gRPC berjalan dengan mTLS di port 50051...")
    log_audit("SERVER_START", "SYSTEM", "SUCCESS", "Server dimulai")
    server.start()
    server.wait_for_termination()

if __name__ == "__main__":
    serve()
