import os
import hashlib
import grpc

import storage_pb2
import storage_pb2_grpc

SERVER_ADDRESS = "localhost:50051"

def main():
    # 1. Muat Sertifikat mTLS Client
    with open("certs/ca.crt", "rb") as f:
        root_certificates = f.read()
    with open("certs/client.key", "rb") as f:
        private_key = f.read()
    with open("certs/client.crt", "rb") as f:
        certificate_chain = f.read()

    credentials = grpc.ssl_channel_credentials(
        root_certificates=root_certificates,
        private_key=private_key,
        certificate_chain=certificate_chain
    )

    # 2. Buat Secure Channel ke Server
    channel = grpc.secure_channel(SERVER_ADDRESS, credentials)
    stub = storage_pb2_grpc.StorageServiceStub(channel)

    print("=== TERSAMBUNG KE DCSM STORAGE SERVICE (mTLS Active) ===")
    
    # 3. Autentikasi / Login
    username = input("Username (contoh: admin / alice): ").strip()
    password = input("Password: ").strip()

    try:
        auth_response = stub.Authenticate(storage_pb2.AuthRequest(username=username, password=password))
        token = auth_response.token
        role = auth_response.role
        print(f"\n[+] Login Sukses! Role: {role}")
    except grpc.RpcError as e:
        print(f"\n[-] Login Gagal: {e.details()}")
        return

    # Header metadata berisi token JWT untuk autorisasi per-request
    metadata = [("authorization", token)]

    # Menu Interaktif
    while True:
        print("\n--- MENU DCSM STORAGE ---")
        print("1. Upload File")
        print("2. Download File")
        print("3. List Files")
        print("4. Keluar")
        choice = input("Pilih menu (1-4): ").strip()

        if choice == "1":
            filepath = input("Masukkan path file yang mau diunggah: ").strip()
            if not os.path.exists(filepath):
                print("[-] File tidak ditemukan!")
                continue

            filename = os.path.basename(filepath)
            with open(filepath, "rb") as f:
                content = f.read()

            checksum = hashlib.sha256(content).hexdigest()
            req = storage_pb2.UploadFileRequest(
                filename=filename,
                content=content,
                sha256_checksum=checksum
            )

            try:
                res = stub.UploadFile(req, metadata=metadata)
                print(f"[+] Response: {res.message}")
            except grpc.RpcError as e:
                print(f"[-] Upload gagal: {e.details()}")

        elif choice == "2":
            filename = input("Masukkan nama file yang mau diunduh: ").strip()
            req = storage_pb2.DownloadFileRequest(filename=filename)
            try:
                res = stub.DownloadFile(req, metadata=metadata)
                # Verifikasi Integritas SHA-256
                computed_sha = hashlib.sha256(res.content).hexdigest()
                if computed_sha != res.sha256_checksum:
                    print("[-] BAHAYA: File terdeteksi mengalami korupsi / checksum mismatch!")
                else:
                    save_path = f"client/downloaded_{res.filename}"
                    with open(save_path, "wb") as f:
                        f.write(res.content)
                    print(f"[+] File berhasil diunduh dan diverifikasi integritasnya! Tersimpan di: {save_path}")
            except grpc.RpcError as e:
                print(f"[-] Download gagal: {e.details()}")

        elif choice == "3":
            try:
                res = stub.ListFiles(storage_pb2.ListFilesRequest(), metadata=metadata)
                print("\n--- Daftar File di Server ---")
                for f in res.filenames:
                    print(f"- {f}")
            except grpc.RpcError as e:
                print(f"[-] Gagal mengambil daftar file: {e.details()}")

        elif choice == "4":
            print("Keluar dari sistem.")
            break

if __name__ == "__main__":
    main()
