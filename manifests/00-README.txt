DURG-FW 26.7.4_143 (product version 4.0.43) - source code package for review
=============================================================================

Release 26.7.4_143 was built on 12-13 December 2026 and is proposed as the DURG-FW release for evaluation (lab/STQC draft
signed with the interim image key; the previous proposals were 26.7.4_128, 26.7.4_134 and 26.7.4_135). It is the update
of 142, built on FreeBSD 15.1-RELEASE-p3 with kit .46 offline and the kit 143 changes: the K13 pfsync watcher after boot,
the F7 DURG-CMS security-report privilege fix, the name-based IDS rule-set verifier check, security report e-mail for any
provider with an outbox retried hourly, an SBOM and release security advisory in the signed manifest, the durg-diag
diagnostics bundle, TPM 2.0 at boot and the durg-rulepack tool. The AI module is os-durg-ai 0.4.3, as in 142. Finding
UPD-143-04 of the 143 test campaign (a false critical integrity alert after the planned update) and the related integrity
fixes are in the kit for build 144, not in the 143 image. Known issue K5 (HA) remains open; K13 is fixed in 143.
Everything here was taken from that build. Nothing in this package needs an internet connection.

Images this source belongs to (SHA-256):
  DURG-FW-26.7.4_143-dvd-amd64.iso     4fdd8a822695a82ca896d9275f69954b093ed5cc5954e7a41140c2c1b8fb61bc
  DURG-FW-26.7.4_143-serial-amd64.img  e6806ea6c25d09a4670734f37a9efca4575f5d092df9519522b3c9c4a09f6604
  DURG-FW-26.7.4_143-vga-amd64.img     8aab3c66c585a175a43e576ddd4cbffd4e43c72954a4b3a8c93a710b5fe61a75

Check the package first:   sha256sum -c SHA256SUMS   (FreeBSD 14+ and Linux)


Contents
--------
00-README.txt               this file
00-AI-MODULE-SUMMARY.txt    one-page summary of the AI module (os-durg-ai 0.4.3)
SHA256SUMS                  SHA-256 of every file in this package
                            300 files, 9.6 GB

01-product-source/          THE SOURCE CODE FOR REVIEW
    DURG-FW-26.7.4_143-source.tar.xz      the exact source the product was built from:
        core/          DURG-FW core (web GUI, MVC framework, configuration, scripts), committed tree
        plugins/       DURG-FW plugins, including security/durg-ai (AI assistant, os-durg-ai 0.4.3)
        src/           FreeBSD 15.1-RELEASE-p3 operating system and the DURGFW kernel, as compiled for the base/kernel sets
        tool-sources/  DURG-FW product tools (installer, update, language, filterlog, dhcrelay, ...)
        MANIFEST.txt   commit ids, image hashes;  SHA256SUMS  every file
    DURG-FW-26.7.4_143-source-MANIFEST.txt  copy of the manifest, readable without unpacking
    Source tarball SHA-256: fad4e33952fb8acedd0b440f211c6db40b8f8d37a2297632ffd44c2cbc74df97
    Licences: core/LICENSE and core/src/durgfw/legal/ (LEGAL-NOTICES.txt, AUTHORS-AND-COPYRIGHTS.txt: every
    copyright notice of the third-party code the product is based on, kept in one file).

02-build-source-export/     HOW THE SOURCE WAS MADE (reproducibility and change evidence)
    The build host's trees after the build, with full version history, and every change as patches:
    tools.tar.gz core.tar.gz plugins.tar.gz ports.tar.gz src.tar.gz   trees incl. .git history
    distfiles.tar          source archives fetched on the build host itself
    changes/               every DURG-FW change against the upstream base, as patches and file lists
                           (build-archive/core-patches, src-patches, plugins/commits, */uncommitted.diff)
    kit/kit/               the DURG-FW build kit used for this release (build-durg-fw.sh and helpers, design
                           documents DURG-FW-*.md/.docx, security audit scripts)
    kit/os-durg-ai/        source of the AI assistant plugin, with its tests and model-pack tool
    kit/durg-fw.conf       the build settings (default password removed; set your own before building)
    MANIFEST.txt, README-RESTORE.txt, SHA256SUMS
    Note: the version history and the patches show the upstream project the product is derived from;
    the product source itself is 01-product-source.

03-build-evidence/          RESULTS OF THE BUILD
    images/   image hashes, verification reports (699 checks passed, 0 failed, 1 expected warning;
              serial and VGA image checks 4 passed, 0 failed each); name scan clean;
              the image manifest SHA256SUMS (8 entries) with its signature (.sig) and the public key,
              SBOM (CycloneDX 1.5, 229 components) and release security advisory, both in the signed
              manifest, signature-bundle contents, core-integrity.mtree (file integrity specification
              of the installed system), verify.env (expected values; passwords removed)
    audits/   ASLR / exploit-mitigation audit per image (network-facing programs all hardened),
              vulnerability report per image (pkg audit at build time: python313 3.13.15 only, assessed
              NOT AFFECTED in the release security advisory; zstd cleared), functional-name changes
              in the web GUI. The kit 143 changes are listed in the release note below.
    build/    complete build log, build trace, kernel configuration, rollback notes
    DURG-FW-26.7.4_143-RELEASE-NOTE.txt   changes, verification, tests, known limits

04-configuration-items/     CONFIGURATION-ITEM LIST
    CI-LIST.txt    product and images, source repositories (upstream base -> DURG-FW revision, size of the
                   change), product tools, build kit and AI plugin files with SHA-256, bundled data
                   (AI model, application-control rules, Suricata/ClamAV signatures)
    packages.csv   all third-party packages in the image: name, version, port origin, licence, SHA-256
                   729 packages

05-offline-rebuild-bundle/  not included for 143
    The offline rebuild bundle (about 36 GB as measured for 135; not made for 143: git mirrors, package
    sets, all third-party source archives) is made with 02-build-source-export/kit/kit/durg-offline-bundle.sh
    on request (method as for 26.7.4_124).

Developer and sponsor: DURG NGFW, Delhi (contact: Dr Amit Singh)


What is NOT in this package (by design)
---------------------------------------
- Private keys: the image-signing key, the package-repository signing key, the update-signing key (firmware
  packs), the AI model-signing key and the DURG-CMS enrollment key never leave their machines. Only public keys are included. The private-key blocks found in
  01-product-source/src are upstream test fixtures and examples (OpenSSL, OpenSSH and FreeBSD test suites,
  manual pages); they are not used by the product.
- Build passwords and service tokens (abuse.ch Auth-Key). The settings file used for this build is
  included with DURG_DEFAULT_PASSWORD blanked. durg-fw.conf.sample shows the documented factory default,
  which every unit forces the operator to change at first login.


Rebuild in short (details: DURG-FW-OFFLINE.md and DURG-FW-BUILD-GUIDE.txt)
--------------------------------------------------------------------------
  1. FreeBSD 15.1 amd64 host, no network needed.
  2. Verify and unpack the offline rebuild bundle (durg-offline-*.tar) to /usr/durg-offline,
     run sh /usr/durg-offline/install-files.sh
  3. Set DURG_DEFAULT_PASSWORD in /root/durg-fw.conf; supply your own signing keys
     (the 26.7.4_143 manifest is signed with the interim image key, same public key as 142, fingerprint
     f0b91e3e40b69ab2145ebe7932e6177b1a2b067736928528ad1e4ceb687eb146; the offline image key signature
     follows before customer release).
  4. cd /root/durg-fw-kit && sh build-durg-fw.sh -p   (pre-flight)   then   sh build-durg-fw.sh
  5. Compare with 03-build-evidence: sh durg-verify.sh on the new images.
  Images are not bit-identical between builds (time stamps, signatures); the source trees and the
  verification results are.
