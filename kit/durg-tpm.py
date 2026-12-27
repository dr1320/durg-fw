#!/usr/local/bin/python3
"""durg-tpm - TPM 2.0 check at boot (DURG-FW kit 143)

    tpm-status.py [--boot]     check the TPM; with --boot also start it when the firmware did not, mix 32 bytes of
                               its random generator into the kernel's entropy pool and log the result (durg-tpm)

Talks to /dev/tpm0 directly with four TPM 2.0 commands (Startup, SelfTest, GetCapability, GetRandom); no TPM
software stack is needed. Writes /var/run/durg-tpm.status (key=value) for the runtime verifier and durg-diag.
A unit without a TPM, or with a TPM 1.2, is reported as such; nothing here ever stops the boot. Exit 0 always.
Lab test 12 Dec 2026: KVM swtpm (TPM 2.0, CRB) on a DURG-FW 142 unit.
"""
import os
import subprocess
import sys
import time

DEV = '/dev/tpm0'
STATUS = '/var/run/durg-tpm.status'
RC_INITIALIZE = 0x100          # TPM_RC_INITIALIZE: the TPM was not started (or is started already, for Startup)
MANUFACTURERS = {'IBM': 'IBM (software TPM)', 'IFX': 'Infineon', 'STM ': 'STMicroelectronics', 'NTC': 'Nuvoton',
                 'INTC': 'Intel (firmware TPM)', 'AMD': 'AMD (firmware TPM)', 'MSFT': 'Microsoft', 'GOOG': 'Google',
                 'ATML': 'Atmel', 'BRCM': 'Broadcom', 'NSM': 'National Semiconductor', 'QCOM': 'Qualcomm'}


def log(msg, prio='notice'):
    subprocess.run(['/usr/bin/logger', '-t', 'durg-tpm', '-p', 'daemon.' + prio, msg], check=False)


def cmd(hexstr):
    fd = os.open(DEV, os.O_RDWR)
    try:
        os.write(fd, bytes.fromhex(hexstr))
        r = os.read(fd, 4096)
    finally:
        os.close(fd)
    if len(r) < 10:
        raise IOError('short TPM answer')
    return int.from_bytes(r[0:2], 'big'), int.from_bytes(r[6:10], 'big'), r


def write_status(st):
    tmp = STATUS + '.tmp'
    with open(tmp, 'w') as f:
        for k in sorted(st):
            f.write('%s=%s\n' % (k, str(st[k]).replace('\n', ' ')))
    os.chmod(tmp, 0o644)
    os.replace(tmp, STATUS)


def main():
    boot = '--boot' in sys.argv[1:]
    st = {'checked': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'present': 'no', 'version': '', 'manufacturer': '',
          'selftest': '', 'entropy': ''}
    if not os.path.exists(DEV):
        st['detail'] = 'no TPM device (none in the machine, switched off in the firmware, or driver not loaded)'
        write_status(st)
        if boot:
            log('no TPM 2.0 found - nothing to do')
        return 0
    st['present'] = 'yes'
    try:
        tag, rc, _ = cmd('80010000000c000001440000')                       # TPM2_Startup(CLEAR)
        if tag == 0x00C4:                                                 # TPM 1.2 answer
            st.update(version='1.2', detail='TPM 1.2: not used by DURG-FW (TPM 2.0 needed)')
            write_status(st)
            if boot:
                log('TPM 1.2 found - not used (TPM 2.0 needed)')
            return 0
        st['version'] = '2.0'
        st['started_by'] = 'already started (firmware)' if rc == RC_INITIALIZE else ('DURG-FW at boot' if rc == 0 else 'error 0x%x' % rc)
        _t, rc, r = cmd('8001000000160000017a000000060000010500000001')     # GetCapability(TPM_PT_MANUFACTURER)
        if rc == 0:
            m = r[-4:].decode('ascii', 'replace').rstrip('\x00')
            st['manufacturer'] = MANUFACTURERS.get(m, MANUFACTURERS.get(m.strip(), m))
        _t, rc, _ = cmd('80010000000b000001430100')                       # TPM2_SelfTest(fullTest=YES)
        st['selftest'] = 'passed' if rc == 0 else 'FAILED (0x%x)' % rc
        if boot:
            _t, rc, r = cmd('80010000000c0000017b0020')                   # TPM2_GetRandom(32)
            n = int.from_bytes(r[10:12], 'big') if rc == 0 and len(r) >= 12 else 0
            if n and any(r[12:12 + n]):
                with open('/dev/random', 'wb') as f:                      # mixed into the pool (not counted)
                    f.write(r[12:12 + n])
                st['entropy'] = '%d bytes mixed into the kernel pool at boot' % n
            else:
                st['entropy'] = 'random generator gave nothing (0x%x)' % rc
    except (OSError, IOError, ValueError) as e:
        st['detail'] = 'TPM did not answer: %s' % e
    write_status(st)
    if boot:
        bad = st['selftest'].startswith('FAILED') or 'detail' in st
        log('TPM %s %s: self-test %s; %s%s' % (st['version'] or '?', st['manufacturer'] or '', st['selftest'] or 'not run',
                                               st['entropy'] or 'no entropy', ('; ' + st['detail']) if 'detail' in st else ''),
            'warning' if bad else 'notice')
    else:
        for k in sorted(st):
            print('%s: %s' % (k, st[k]))
    return 0


if __name__ == '__main__':
    sys.exit(main())
