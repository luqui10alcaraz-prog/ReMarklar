"""SeaBIOS smoke test. Only regular image files, disposable overlays, stop as soon as XNU reports the BSD root."""
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def run(path, usb):
    if not path.is_file() or ',' in str(path):
        raise ValueError('use a regular image in a path without commas')
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        serial, debug, monitor = tmp/'serial', tmp/'debug', tmp/'hmp'
        cmd = ['qemu-system-i386', '-machine', 'pc,accel=tcg', '-cpu', 'pentium3,-apic',
               '-m', '384', '-smp', '1', '-nodefaults', '-nic', 'none', '-vga', 'std',
               '-display', 'none', '-serial', 'file:'+str(serial), '-debugcon', 'file:'+str(debug),
               '-monitor', 'unix:'+str(monitor)+',server=on,wait=off', '-no-reboot',
               '-drive', f'file={path},format=raw,snapshot=on,id=src,if=none']
        if usb:
            cmd += ['-device', 'piix3-usb-uhci,id=uhci', '-device', 'usb-storage,bus=uhci.0,drive=src,bootindex=1']
        else:
            cmd += ['-device', 'ide-hd,bus=ide.0,unit=0,drive=src,bootindex=1']
        sent = False
        q = subprocess.Popen(cmd, stdin=subprocess.DEVNULL)
        try:
            limit = time.monotonic()+45
            while time.monotonic() < limit and q.poll() is None:
                if usb and not sent and debug.exists() and b'Pulsa 1 o 2' in debug.read_bytes():
                    with socket.socket(socket.AF_UNIX) as s:
                        s.settimeout(1)
                        s.connect(str(monitor))
                        s.recv(2048)
                        s.sendall(b'sendkey 1\n')
                        time.sleep(.15)
                    sent = True
                if serial.exists() and b'BSD root:' in serial.read_bytes():
                    break
                time.sleep(.025)
        finally:
            q.terminate()
            q.wait(timeout=10)
        output = serial.read_bytes()
        print(debug.read_text(errors='replace'))
        print(output.decode('latin-1', 'replace'))
        if not (b'Darwin Kernel Version 1.3.2' in output and b'BSD root: disk0s2' in output):
            raise SystemExit('XNU did not confirm disk0s2')


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] not in ('usb', 'ide'):
        raise SystemExit('boot_smoke.py usb|ide FILE')
    run(Path(sys.argv[2]), sys.argv[1] == 'usb')
