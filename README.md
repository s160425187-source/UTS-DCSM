# UAS DCSM (KP R) — Secure Distributed File Storage di Kubernetes

- **Mata Kuliah**: Distributed Computing Security Model (1604C49G) — Universitas Surabaya
- **Mahasiswa**: Ilham Akbar Ar-reza (`160425187`) — Kelas RPL / Asinkron (KP R)
- **Repository**: https://github.com/s160425187-source/UTS-DCSM
- **Lingkungan**: Docker Desktop Kubernetes (single-node, `desktop-control-plane`), Docker `29.9.3`, `kubectl v1.36.1`, `containerd://2.3.1`

## Arsitektur Singkat
- `storage-service` (ClusterIP `:50051`, gRPC mTLS, `dcsm-storage:1.0`, `sa-storage`, UID `10001`, `readOnlyRootFilesystem: true`)
- `gateway-service` (NodePort `8080:30080`, Flask + Gunicorn `23.0.0`, `dcsm-gateway:1.0`, `sa-gateway`, UID `10001`, `readOnlyRootFilesystem: true`)
- Kontrol: RBAC *least privilege*, `NetworkPolicy` (`default-deny-ingress` + `allow-gateway-to-storage`), 3 Kubernetes `Secret` imperatif, `securityContext` hardening, audit log JSON + Kubernetes Events + Gunicorn logs.

## Urutan Reproduksi dari Nol (`build -> deploy -> uji`)

### 1. Prasyarat & Sertifikat mTLS Lokal
Pastikan folder `certs/` berisi `ca.crt`, `ca.key`, `server.crt` (dengan SAN `DNS:storage-service`, `DNS:storage-service.dcsm-uas.svc.cluster.local`), `server.key`, `client.crt`, dan `client.key` (folder `certs/` dikecualikan melalui `.gitignore` dan `.dockerignore` sehingga tidak diikutsertakan pada commit terbaru maupun image Docker). Dependensi Python terkunci pada `requirements.txt` di root repository.

### 2. Build Image Berversi (`:1.0`, tanpa `:latest`)
```powershell
docker build -f Dockerfile.storage -t dcsm-storage:1.0 .
docker build -f Dockerfile.gateway -t dcsm-gateway:1.0 .
```

### 3. Deploy Namespace, Secrets (Imperatif), & Manifest YAML
```powershell
kubectl apply -f k8s/00-namespace.yaml

kubectl create secret generic storage-tls-secret -n dcsm-uas `
  --from-file=ca.crt=certs/ca.crt --from-file=server.crt=certs/server.crt --from-file=server.key=certs/server.key

kubectl create secret generic gateway-tls-secret -n dcsm-uas `
  --from-file=ca.crt=certs/ca.crt --from-file=client.crt=certs/client.crt --from-file=client.key=certs/client.key

kubectl create secret generic app-auth-secret -n dcsm-uas `
  --from-literal=ADMIN_PASSWORD="<ISI_PASSWORD_KUAT>" `
  --from-literal=ALICE_PASSWORD="<ISI_PASSWORD_KUAT>" `
  --from-literal=JWT_SECRET_KEY="<ISI_RANDOM_HEX_64>"

kubectl apply -f k8s/
kubectl get pods,svc,sa,role,rolebinding,networkpolicy -n dcsm-uas -o wide
```

### 4. Pengujian Fungsional & Kontrol Keamanan
Terminal 1 (biarkan terbuka — pada Docker Desktop WSL2, `NodePort 30080` berada di jaringan internal node):
```powershell
kubectl port-forward svc/gateway-service 8080:8080 -n dcsm-uas
```
Terminal 2:
```powershell
Invoke-RestMethod -Uri "http://localhost:8080/health"
kubectl exec deployment/storage-deployment -n dcsm-uas -- sh -c "id; touch /app/test_ro.txt 2>&1; true"
kubectl auth can-i get configmaps/dcsm-config --as=system:serviceaccount:dcsm-uas:sa-gateway -n dcsm-uas
kubectl auth can-i get secrets --as=system:serviceaccount:dcsm-uas:sa-gateway -n dcsm-uas
kubectl run attacker-test --rm -i --restart=Never -n dcsm-uas --image=python:3.11-slim -- python -c "import socket; s=socket.socket(); s.settimeout(3); print(s.connect_ex(('storage-service',50051)))"
kubectl logs deployment/storage-deployment -n dcsm-uas
```

### 5. Simulasi Insiden `INC-DCSM-2026-001` (Tampering SHA-256)
Lihat Bab C pada Laporan Akhir (`D1`/`D3`) untuk urutan pemicu -> deteksi (`HTTP 422 DATA_LOSS` / `DENY`) -> *containment* (`scale gateway=0`) -> *eradication* (`rm -f /data/storage/uji-uas.txt`) -> pemulihan & verifikasi ulang hash `261ac5909282...`.

## Isi Folder `bukti/` (Deliverable D5)
- `scope.txt`, `cluster-status.txt`, `k8s-events.txt`, `gateway-logs.txt`
- `incident-detect-log.txt`, `forensic-storage-before-recovery.log`, `incident-recovery-log.txt`
- Tangkapan layar verifikasi (token disensor maks. 8 karakter pertama)
