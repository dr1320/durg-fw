# DURG-FW kit .56 - the fleet update channel (signature packs and offline firmware updates through DURG-CMS)

Air-gapped units cannot reach a mirror. From kit .56 DURG-CMS (3.2) pushes two kinds of pack to them over the
existing, certificate-pinned management connection:

| Pack | Made with | Installed on the unit by | Trust |
|---|---|---|---|
| Signature pack (`.tgz`) | `durg-sigpack.sh` | `sigpack-apply.sh` -> `sigload.sh` | every file against the pack's SHA256SUMS; who sent it = the DURG-CMS API key |
| Firmware update pack (`.tar`) | `durg-updatepack.sh` | `fwupdate-apply.sh` -> `durgfw-update -u -f -l` | pack signature (`SHA256SUMS.sig`, update-signing key) when the unit has `update-signing.pub`; then every set signature against the repository fingerprints the unit trusts (as an online update) |

## New on the unit

| File | Purpose |
|---|---|
| `Api/SigpackController.php`, `scripts/durg/sigpack-apply.sh` | `api/durgcms/sigpack/{begin,chunk,finish,status}` - privilege `api-durgcms-sigpack` (manage tier) |
| `Api/FwupdateController.php`, `scripts/durg/fwupdate-apply.sh` | `api/durgcms/fwupdate/{begin,chunk,finish,status}` - privilege `api-durgcms-fwupdate` (manage tier) |
| `actions_durgcms.conf` | `[sigpack.apply]`, `[fwupdate.apply]`, `[fwupdate.apply-local]`, `[fwupdate.clean]` |
| `/usr/local/etc/durg/update-signing.pub` | only with `UPDATE_SIGN_PUBKEY` (default `IMAGE_SIGN_PUBKEY`): the unit then REQUIRES signed firmware packs. Root-owned, not writable by others |

A pack arrives in pieces of at most 8 MB (the web GUI accepts at most `GUI_MAX_UPLOAD_MB` per request), the unit
checks the size and SHA-256 of the whole pack, then installs it in the background; DURG-CMS asks for the result.
One upload at a time per kind; an unfinished upload is deleted after 2 hours. Uploads live in `/var/tmp/durg-sigpack`
and `/var/db/durg-fwupdate` (0700, root). Existing units get the two privileges by renewing their enrollment file.

## Firmware update pack

### Keys

| Key | Private part | Public part | Signs |
|---|---|---|---|
| Repository key | `repo.key`, signing host only | `repo.pub` (`SIGNING_PUBKEY`), fingerprint on every unit | base, kernel and packages sets; the package catalogue |
| Update-signing key | `update-sign.key`, signing host only, with a passphrase | `UPDATE_SIGN_PUBKEY` -> `/usr/local/etc/durg/update-signing.pub` on every unit | the pack's `SHA256SUMS`, which lists `UPDATE-INFO` (the release) |

Keep the update-signing key apart from the image-signing key: a leaked update key lets an attacker install packs
as any release, but only with sets that the repository key signed. Make it once, on the signing host:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -aes256 -out update-sign.key   # asks for a passphrase
openssl pkey -in update-sign.key -pubout -out update-sign.pub      # copy the .pub to the build host, UPDATE_SIGN_PUBKEY
```

Units get `update-signing.pub` from the next build. From then on they refuse unsigned packs, packs signed with
another key, and packs whose `UPDATE-INFO` or `SHA256SUMS` was changed after signing.

### Signing without moving the keys or the sets (two rounds of hashes)

Only short text files travel between the build host and the signing host; the 3.8 GB sets stay on the build host
and the private keys never leave the signing host. The signing host needs only `openssl` and `sh` (`sign-hashes.sh`).

```sh
# build host, right after the build (the next build rewrites the packages set)
sh durg-packsign.sh request                       # -> packsign/REQUEST-1.txt (4 hashes) + packsign/CATALOGUE-1.tar
# signing host - review the package changes it shows, then type the release to approve
sh sign-hashes.sh -k repo.key -c repo.pub -p CATALOGUE-1.tar REQUEST-1.txt > RESPONSE-1.txt
# build host
sh durg-packsign.sh apply1 RESPONSE-1.txt          # -> REQUEST-2.txt (1 hash + the pack's UPDATE-INFO and SHA256SUMS)
# signing host - READ the UPDATE-INFO it prints: units install this pack only as that release
sh sign-hashes.sh -k repo.key -c repo.pub -u update-sign.key REQUEST-2.txt > RESPONSE-2.txt
# build host
sh durg-packsign.sh apply2 RESPONSE-2.txt          # -> packsign/sets (signed) and packsign/pack
sh durg-updatepack.sh -s /usr/durg-releases/packsign/sets -m /usr/durg-releases/packsign/pack
#  -> DURG-FW-<core release>-update-amd64.tar + .sha256   (UPDATE-INFO, SHA256SUMS, SHA256SUMS.sig, sets/ with .sig)
```

- Two rounds because the packages set contains the catalogue signatures: its hash exists only after round 1.
- `durg-packsign.sh` takes the public keys from `/root/durg-fw.conf` (`SIGNING_PUBKEY`, `UPDATE_SIGN_PUBKEY`);
  `-c` and `-u` override them (all three steps, e.g. for a lab key), `-w` sets the work directory.
- `sign-hashes.sh` checks the request before it signs anything: the keys match, the request is for this
  `repo.pub` (byte for byte), exactly the expected names, the release in the names and in `UPDATE-INFO`,
  and the update-signing key the build host expects. A refused request prints nothing on stdout.
  A key with a passphrase is asked for once, on the terminal.
- Every returned signature is checked on the build host against the public keys before it is used, and
  `durg-updatepack.sh -m` checks the pack against `SHA256SUMS.sig` again (`-P update.pub`).
- Time on the build host: about 2 minutes for the two rounds (30 s of it checks every package file) and under a
  minute for the pack.

### Package review and signing record (signing host)

- `durg-packsign.sh request` checks that the packages set holds exactly the package files its catalogue lists,
  each with the catalogue's checksum, and that the two catalogue files list the same packages. It then writes
  `CATALOGUE-1.tar` (the catalogue, about 2 MB) next to `REQUEST-1.txt`.
- In round 1, `sign-hashes.sh -p CATALOGUE-1.tar` checks that the catalogue files are the ones whose hashes it
  signs and that the core package is the release in the request. It compares the package list with the list
  approved for the previous release and shows every change: added, removed, upgraded, and rebuilt (same version,
  new checksum). A changed list is signed only after you type the release on the terminal (`-y` approves without
  the question - read the changes first). An unchanged list needs no answer. The first review has no previous
  list: all packages are new, and the full list is written to `packages/<release>.review` for reading.
- Every signing is appended to `signing.log` before anything is signed: time, host, request hash, key
  fingerprints, every hash signed, the package summary and changes, the pack's `UPDATE-INFO`, and the hash of the
  response. If the record cannot be written, nothing is signed.
- The record lives in `~/durg-signing-state` (`-d DIR` to choose): `signing.log`, `packages/<release>.list`
  (approved lists), `packages/LAST`. Keep it with the keys and back it up with them; without it the next review
  starts again from "all new".

On the DURG-CMS host: `sudo durgctl fwpack-import DURG-FW-26.7.4_131-update-amd64.tar` (the CMS shows
"pack signature included"), then Updates > Firmware updates > Push.

What the unit does (`fwupdate-apply.sh`): layout check (only the expected names, plain files) -> pack signature
(if `update-signing.pub` is installed) -> every file against SHA256SUMS -> UPDATE-INFO: DURG-FW, this architecture
and FreeBSD major, a core release newer than the installed one (`pkg version -t`; the same release only with
"Reinstall", older never) -> free space -> `durgfw-update -u -f -l <sets> -r <set release>` (set signatures checked
by `durgfw-verify`) -> reboot at once if asked, else at the next reboot. By hand on a unit:
`configctl durgcms fwupdate apply-local /path/pack.tar 1 0` (reboot 1, force 0); result in
`/var/db/durg-fwupdate/<id>/result.txt`, upgrade log `durgfw-update -G`.

## Tested (build 26.7.4_131, lab repository key, update-signing key, through DURG-CMS)

| Test | Result |
|---|---|
| Upgrade 26.7.4_130 -> 26.7.4_131 with a signed pack (130 has no `update-signing.pub` yet) | installed |
| On 131: unsigned pack | refused - "this unit requires signed update packs" |
| On 131: pack signed with another key | refused - "SHA256SUMS.sig does not verify" |
| On 131: genuine 131 pack relabelled 132 (`UPDATE-INFO` and `SHA256SUMS` rewritten) | refused - "SHA256SUMS.sig does not verify" |
| On 131: genuine 131 pack, no "Reinstall" | signature verified, then refused - "already installed" |
| On 131: genuine 131 pack, "Reinstall" | signature verified, 226 packages reinstalled, unit back on 131 |

Still open: upload speed through the management tunnel (the lab CMS reaches the unit directly: 3.8 GB in about
3 minutes).
