import os
import time
import json
import hashlib
import jwt
from concurrent import futures
import grpc

import storage_pb2
import storage_pb2_grpc

SECRET_KEY = os.environ.get("JWT_SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY environment variable wajib diset dari Kubernetes Secret!")

CERTS_DIR = os.environ.get("CERTS_DIR", "/etc/certs")
STORAGE_DIR = os.environ.get("STORAGE_DIR", "/data/storage")
LOG_FILE = os.environ.get("LOG_FILE", "/data/logs/audit.json")
CHECKSUM_FILE = os.environ.get("CHECKSUM_FILE", "/data/storage/checksums.json")

USERS_DB = {
    "admin": {"password": os.environ.get("ADMIN_PASSWORD", ""), "role": "admin"},
    "alice": {"password": os.environ.get("ALICE_PASSWORD", ""), "role": "user"},
}


def log_audit(action, subject, target, decision, details=""):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    log_entry = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "subject": subject,
        "action": action,
        "target": target,
        "decision": decision,  # ALLOW atau DENY
        "details": details,
    }
    line = json.dumps(log_entry)
    print(line, flush=True)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")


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


def verify_jwt_token(context, action, target="-"):
    metadata = dict(context.invocation_metadata())
    token = metadata.get("authorization")
    if not token:
        log_audit(action, "anonymous", target, "DENY", "Token tidak ditemukan")
        context.abort(grpc.StatusCode.UNAUTHENTICATED, "Token tidak ditemukan")
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        log_audit(action, "unknown", target, "DENY", "Token kedaluwarsa")
        context.abort(grpc.StatusCode.UNAUTHENTICATED, "Token kedaluwarsa")
    except jwt.InvalidTokenError:
        log_audit(action, "unknown", target, "DENY", "Token tidak valid")
        context.abort(grpc.StatusCode.UNAUTHENTICATED, "Token tidak valid")


class StorageServiceServicer(storage_pb2_grpc.StorageServiceServicer):

    def Authenticate(self, request, context):
        user_info = USERS_DB.get(request.username)
        if user_info and user_info["password"] and user_info["password"] == request.password:
            payload = {
                "sub": request.username,
                "role": user_info["role"],
                "exp": time.time() + 3600,
            }
            token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
            log_audit("AUTHENTICATE", request.username, "auth-endpoint", "ALLOW", f"Role: {user_info['role']}")
            return storage_pb2.AuthResponse(token=token, role=user_info["role"])

        log_audit("AUTHENTICATE", request.username, "auth-endpoint", "DENY", "Kredensial salah")
        context.abort(grpc.StatusCode.UNAUTHENTICATED, "Username atau password salah")

    def UploadFile(self, request, context):
        payload = verify_jwt_token(context, "UPLOAD", request.filename)
        username = payload["sub"]

        safe_name = os.path.basename(request.filename)
        computed_sha = hashlib.sha256(request.content).hexdigest()
        if computed_sha != request.sha256_checksum:
            log_audit("UPLOAD", username, safe_name, "DENY", "SHA-256 mismatch saat upload")
            return storage_pb2.UploadFileResponse(success=False, message="SHA-256 Mismatch!")

        os.makedirs(STORAGE_DIR, exist_ok=True)
        filepath = os.path.join(STORAGE_DIR, safe_name)
        with open(filepath, "wb") as f:
            f.write(request.content)

        save_checksum(safe_name, computed_sha)
        log_audit("UPLOAD", username, safe_name, "ALLOW", f"SHA256: {computed_sha[:12]}...")
        return storage_pb2.UploadFileResponse(success=True, message="File berhasil diunggah")

    def DownloadFile(self, request, context):
        payload = verify_jwt_token(context, "DOWNLOAD", request.filename)
        username = payload["sub"]

        safe_name = os.path.basename(request.filename)
        filepath = os.path.join(STORAGE_DIR, safe_name)
        if not os.path.exists(filepath):
            log_audit("DOWNLOAD", username, safe_name, "DENY", "File tidak ditemukan")
            context.abort(grpc.StatusCode.NOT_FOUND, "File tidak ditemukan")

        with open(filepath, "rb") as f:
            content = f.read()

        computed_sha = hashlib.sha256(content).hexdigest()
        checksums = load_checksums()
        original_sha = checksums.get(safe_name)

        if original_sha and computed_sha != original_sha:
            log_audit("DOWNLOAD", username, safe_name, "DENY", "TAMPERING DETECTED! Hash SHA-256 tidak cocok.")
            context.abort(
                grpc.StatusCode.DATA_LOSS,
                "Integritas berkas terganggu! Berkas di server telah diubah (Tampered).",
            )

        log_audit("DOWNLOAD", username, safe_name, "ALLOW", "Integritas SHA-256 valid")
        return storage_pb2.DownloadFileResponse(
            filename=safe_name,
            content=content,
            sha256_checksum=computed_sha,
        )

    def ListFiles(self, request, context):
        payload = verify_jwt_token(context, "LIST_FILES", "storage-dir")
        username = payload["sub"]

        if os.path.exists(STORAGE_DIR):
            files = [f for f in os.listdir(STORAGE_DIR) if f != "checksums.json"]
        else:
            files = []

        log_audit("LIST_FILES", username, "storage-dir", "ALLOW", f"Total file: {len(files)}")
        return storage_pb2.ListFilesResponse(filenames=files)


def serve():
    os.makedirs(STORAGE_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=10))
    storage_pb2_grpc.add_StorageServiceServicer_to_server(StorageServiceServicer(), server)

    with open(os.path.join(CERTS_DIR, "server.key"), "rb") as f:
        private_key = f.read()
    with open(os.path.join(CERTS_DIR, "server.crt"), "rb") as f:
        certificate_chain = f.read()
    with open(os.path.join(CERTS_DIR, "ca.crt"), "rb") as f:
        root_certificates = f.read()

    server_credentials = grpc.ssl_server_credentials(
        [(private_key, certificate_chain)],
        root_certificates=root_certificates,
        require_client_auth=True,
    )

    server.add_secure_port("[::]:50051", server_credentials)
    log_audit("SERVER_START", "system", "grpc-50051", "ALLOW", "Storage gRPC mTLS aktif")
    server.start()
    server.wait_for_termination()


if __name__ == "__main__":
    serve()