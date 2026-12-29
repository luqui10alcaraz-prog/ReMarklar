"""Measure the PS/2 arrow in QEMU's 1024x768 Setup Assistant on its blue top band.
No clicks, no QEMU exit. Requires a local HMP socket for each running guest.
"""
import argparse
import json
import os
from pathlib import Path
import socket
import tempfile
import time


def cpu(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return (int(fields[11])+int(fields[12])) / os.sysconf('SC_CLK_TCK')


def guest(path):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(path)
    def cmd(text):
        if text:
            s.sendall(text.encode('ascii')+b'\n')
        buf = b''
        while not buf.endswith(b'(qemu) '):
            msg = s.recv(65536)
            if not msg:
                raise IOError('QEMU monitor closed')
            buf += msg
    cmd('')
    pid = int.from_bytes(s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)[:4], 'little')
    return pid, cmd


def arrow(path):
    with path.open('rb') as f:
        assert f.readline() == b'P6\n' and f.readline() == b'1024 768\n' and f.readline() == b'255\n'
        band = f.read(1024*64*3)
    # On the blue backdrop the arrow has both near-black and white pixels.
    xs = [i//3 % 1024 for i in range(0, len(band), 3) if band[i] < 20 and max(band[i:i+3]) < 24]
    white = sum(band[i] > 230 and min(band[i:i+3]) > 220 for i in range(0, len(band), 3))
    if len(xs) < 10 or white < 10 or max(xs)-min(xs) > 25:
        return None
    return min(xs)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("sockets", nargs='+')
    ap.add_argument("--seconds", type=int, default=10)
    a = ap.parse_args()
    targets = [guest(p) for p in a.sockets]
    start = time.monotonic()
    before = [cpu(pid) for pid, _ in targets]
    time.sleep(a.seconds)
    elapsed = time.monotonic()-start
    ratios = [round(100*(cpu(pid)-t)/elapsed, 1) for t, (pid, _) in zip(before, targets)]
    with tempfile.TemporaryDirectory(dir='/dev/shm') as d:
        for name, ratio, (pid, cmd) in zip(a.sockets, ratios, targets):
            shot = Path(d)/'band.ppm'
            positions = []
            for step in [6]*10 + [-6]*10:
                cmd('mouse_move %d 0' % step)
                time.sleep(0.23)
                cmd('screendump '+str(shot))
                positions.append(arrow(shot))
            print(json.dumps(dict(socket=name, idle_process_percent=ratio, seconds=round(elapsed, 2),
                                  x=positions, visible=sum(x is not None for x in positions))))
