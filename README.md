# DURG-FW

**DURG-FW 26.7.4_143 (product version 4.0.43)** — hardened, air-gap-ready firewall build kit, AI assistant plugin (`os-durg-ai 0.4.3`), upstream patch sets, build evidence, SBOM, and configuration-item manifests.

Built on **FreeBSD 15.1-RELEASE-p3** with kit `.46` offline and kit `143` changes.

> **Security notice:** Private signing keys, build passwords, service tokens, and lab test keys (`*.key`) are intentionally excluded from this public repository. Large multi-GB base source tarballs and compiled ISO/IMG images are also excluded (GitHub enforces a 100 MB per-file limit).

---

## Repository Layout

| Path | Description |
|---|---|
| `kit/` | DURG-FW build kit (`build-durg-fw.sh`, helpers, design docs, audit scripts, assets, CMS enrollment & GUI overlays) |
| `os-durg-ai/` | AI assistant plugin (`os-durg-ai 0.4.3`), tests, and model-pack tooling |
| `durg-fw.conf` | Build configuration template (`DURG_DEFAULT_PASSWORD` blanked) |
| `changes/` | Patches and file lists capturing DURG-FW changes against the upstream base (`core`, `src`, `plugins`, `ports`, `tools`) |
| `evidence/` | Build 143 verification reports, CycloneDX 1.5 SBOM, release security advisory, ASLR/vulnerability audits, kernel config, build logs, and release note |
| `configuration-items/` | `CI-LIST.txt` and `packages.csv` (729 packages with versions, origins, licences & SHA-256) |
| `manifests/` | Delivery `00-README.txt`, `00-AI-MODULE-SUMMARY.txt`, source archive manifest, and serial image verification records |
| `.github/workflows/` | Automated kit validation (`validate.yml`) and self-hosted FreeBSD ISO build workflow (`build-iso.yml`) |

---

## Release 26.7.4_143 Image Hashes (SHA-256)

| Image | SHA-256 |
|---|---|
| `DURG-FW-26.7.4_143-dvd-amd64.iso` | `4fdd8a822695a82ca896d9275f69954b093ed5cc5954e7a41140c2c1b8fb61bc` |
| `DURG-FW-26.7.4_143-serial-amd64.img` | `e6806ea6c25d09a4670734f37a9efca4575f5d092df9519522b3c9c4a09f6604` |
| `DURG-FW-26.7.4_143-vga-amd64.img` | `8aab3c66c585a175a43e576ddd4cbffd4e43c72954a4b3a8c93a710b5fe61a75` |
| `DURG-FW-26.7.4_143-source.tar.xz` *(archive not in Git)* | `fad4e33952fb8acedd0b440f211c6db40b8f8d37a2297632ffd44c2cbc74df97` |

---

## Building ISOs

### On a FreeBSD 15.1 amd64 Build Host
Full ISO/IMG builds require a **FreeBSD 15.1 amd64** host with the offline rebuild bundle (`/usr/durg-offline`) or upstream FreeBSD/OPNsense source mirrors, signing keys, and ~40 GB free disk:

1. Prepare `/usr/durg-offline` (see `kit/DURG-FW-OFFLINE.md` and `kit/DURG-FW-BUILD-GUIDE.txt`).
2. Copy `durg-fw.conf` to `/root/durg-fw.conf` and set `DURG_DEFAULT_PASSWORD`.
3. Run pre-flight checks and build:
   ```sh
   cd kit
   sh build-durg-fw.sh -p   # pre-flight
   sh build-durg-fw.sh      # full ISO / serial / VGA build
   ```

### From GitHub Actions (Online Hybrid Cached-Base Build)
Full setup guide: [`docs/ONLINE-BUILD.md`](docs/ONLINE-BUILD.md).

- **`.github/workflows/validate.yml`** runs automatically on every push and pull request to `main` (POSIX `sh -n`, Python `py_compile`, and private-key check).
- **`.github/workflows/build-base-cache.yml`** runs **once per FreeBSD / OPNsense bump** on a self-hosted FreeBSD 15.1 amd64 runner (`[self-hosted, freebsd, amd64]`), builds base/kernel + upstream packages online, and caches them in **Cloudflare R2 / S3**.
- **`.github/workflows/build-iso.yml`** runs on every `v*` tag or manual dispatch with modes `preflight`, `delta` *(restores cached base & builds DURG-FW delta only)*, or `full`, uploads finished `.iso`/`.img` files to **R2 / S3**, and saves checksums as a GitHub Actions artifact.

---

## Related Repository
- Central management console: [dr1320/durg-cms](https://github.com/dr1320/durg-cms)
