# Online Hybrid Build Setup (Option 2)

This repository is configured for **Option 2: Hybrid Cached-Base + Online Delta Build**, so all future DURG-FW ISO builds are triggered from GitHub without an offline pendrive bundle.

```
[Once per FreeBSD / OPNsense bump]
  Actions → Build Base Cache (R2 / S3)
    → Compiles FreeBSD 15.1 base/kernel + upstream packages online
    → Uploads durg-base-26.7.4.tar + .sha256 to Cloudflare R2 / S3

[Every push tag (v*) or manual build]
  Actions → Build DURG-FW ISO & Images (mode: delta)
    → Downloads & verifies durg-base-26.7.4.tar from R2 / S3
    → Rebuilds DURG-FW delta (core, os-durg-ai, kit overlays)
    → Assembles ISO / serial / VGA images + SHA256SUMS
    → Uploads finished images to R2 / S3 (bypasses GitHub's 2 GB release asset limit)
    → Attaches SHA256SUMS as a GitHub Actions artifact
```

---

## 1. Provision a FreeBSD 15.1 amd64 Runner VM

Recommended specs:
- **OS:** FreeBSD 15.1-RELEASE amd64
- **CPU / RAM:** 8 vCPU, 16–32 GB RAM
- **Disk:** 100 GB SSD
- **Network:** Outbound HTTPS to GitHub, FreeBSD mirrors, and your R2/S3 bucket

Install prerequisites on the VM:
```sh
pkg update
pkg install -y git curl bash ca_root_nss py311-awscli
```

Register the GitHub Actions self-hosted runner on the VM (using the token from **Settings → Actions → Runners → New self-hosted runner**) with labels:
```
self-hosted, freebsd, amd64
```

---

## 2. Create an Object Storage Bucket (Cloudflare R2 or AWS S3)

Cloudflare R2 is recommended (zero egress fees when downloading 6+ GB ISOs and cached base tarballs).

Bucket layout:
```
s3://<S3_BUCKET>/
  base-cache/26.7.4-15.1-RELEASE-p3/
    durg-base-26.7.4.tar
    durg-base-26.7.4.tar.sha256
  releases/<version>-<run_number>/
    DURG-FW-<version>-dvd-amd64.iso
    DURG-FW-<version>-serial-amd64.img
    DURG-FW-<version>-vga-amd64.img
    *.sha256
```

---

## 3. Add GitHub Actions Secrets

Under **Settings → Secrets and variables → Actions**, add:

| Secret | Required | Purpose |
|---|---|---|
| `DURG_DEFAULT_PASSWORD` | Yes | Default root password injected into temp `durg-fw.conf` |
| `S3_BUCKET` | Yes (for cache & image upload) | R2 / S3 bucket name |
| `S3_ENDPOINT` | R2 / MinIO only | e.g. `https://<account_id>.r2.cloudflarestorage.com` (leave empty for AWS S3) |
| `AWS_ACCESS_KEY_ID` | Yes (for R2 / S3) | Access key with read/write to `S3_BUCKET` |
| `AWS_SECRET_ACCESS_KEY` | Yes (for R2 / S3) | Secret key for `S3_BUCKET` |

> **Security:** Production STQC/release signing keys should stay offline if required by your compliance policy; sign the downloaded manifest separately after downloading the build outputs.

---

## 4. Run Your Builds from GitHub

1. **First time (or when bumping FreeBSD / OPNsense):**
   Go to **Actions → Build Base Cache (R2 / S3) → Run workflow**.
2. **Every DURG-FW build thereafter:**
   Go to **Actions → Build DURG-FW ISO & Images → Run workflow** and choose:
   - `preflight` — fast check only (`build-durg-fw.sh -p`)
   - `delta` — restores base cache + builds DURG-FW delta & images *(recommended)*
   - `full` — rebuilds everything online from scratch
   Or push a tag (`git tag v26.7.4_144 && git push origin v26.7.4_144`).
