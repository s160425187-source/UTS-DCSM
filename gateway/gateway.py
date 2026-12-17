import os
import hashlib
import grpc
from flask import Flask, request, jsonify, Response

import storage_pb2
import storage_pb2_grpc

app = Flask(__name__)

STORAGE_ADDRESS = os.environ.get("STORAGE_ADDRESS", "storage-service:50051")
CERTS_DIR = os.environ.get("CERTS_DIR", "/etc/certs")


def get_stub():
    with open(os.path.join(CERTS_DIR, "ca.crt"), "rb") as f:
        root_certificates = f.read()
    with open(os.path.join(CERTS_DIR, "client.key"), "rb") as f:
        private_key = f.read()
    with open(os.path.join(CERTS_DIR, "client.crt"), "rb") as f:
        certificate_chain = f.read()

    credentials = grpc.ssl_channel_credentials(
        root_certificates=root_certificates,
        private_key=private_key,
        certificate_chain=certificate_chain,
    )
    channel = grpc.secure_channel(STORAGE_ADDRESS, credentials)
    return storage_pb2_grpc.StorageServiceStub(channel)


def grpc_error_response(e):
    code = e.code()
    status_map = {
        grpc.StatusCode.UNAUTHENTICATED: 401,
        grpc.StatusCode.PERMISSION_DENIED: 403,
        grpc.StatusCode.NOT_FOUND: 404,
        grpc.StatusCode.DATA_LOSS: 422,
        grpc.StatusCode.UNAVAILABLE: 503,
    }
    return jsonify({"error": e.details(), "grpc_code": code.name}), status_map.get(code, 500)


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "gateway", "target": STORAGE_ADDRESS})


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    try:
        stub = get_stub()
        res = stub.Authenticate(storage_pb2.AuthRequest(username=username, password=password))
        return jsonify({"token": res.token, "role": res.role})
    except grpc.RpcError as e:
        return grpc_error_response(e)


@app.post("/upload")
def upload():
    token = request.headers.get("Authorization", "")
    metadata = [("authorization", token)] if token else []

    if "file" in request.files:
        uploaded = request.files["file"]
        filename = uploaded.filename
        content = uploaded.read()
    else:
        data = request.get_json(silent=True) or {}
        filename = data.get("filename", "")
        content = data.get("content", "").encode("utf-8")

    if not filename:
        return jsonify({"error": "Filename wajib diisi"}), 400

    checksum = hashlib.sha256(content).hexdigest()
    try:
        stub = get_stub()
        req = storage_pb2.UploadFileRequest(
            filename=filename,
            content=content,
            sha256_checksum=checksum,
        )
        res = stub.UploadFile(req, metadata=metadata)
        return jsonify({"success": res.success, "message": res.message, "sha256": checksum})
    except grpc.RpcError as e:
        return grpc_error_response(e)


@app.get("/download/<filename>")
def download(filename):
    token = request.headers.get("Authorization", "")
    metadata = [("authorization", token)] if token else []
    try:
        stub = get_stub()
        res = stub.DownloadFile(storage_pb2.DownloadFileRequest(filename=filename), metadata=metadata)
        computed_sha = hashlib.sha256(res.content).hexdigest()
        if computed_sha != res.sha256_checksum:
            return jsonify({"error": "Checksum mismatch di sisi gateway!"}), 422

        return Response(
            res.content,
            mimetype="application/octet-stream",
            headers={"X-SHA256-Checksum": computed_sha},
        )
    except grpc.RpcError as e:
        return grpc_error_response(e)


@app.get("/files")
def list_files():
    token = request.headers.get("Authorization", "")
    metadata = [("authorization", token)] if token else []
    try:
        stub = get_stub()
        res = stub.ListFiles(storage_pb2.ListFilesRequest(), metadata=metadata)
        return jsonify({"filenames": list(res.filenames)})
    except grpc.RpcError as e:
        return grpc_error_response(e)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)