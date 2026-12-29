"""Drive the Rust menu in a real Linux PTY without installing packages."""
import os
import pty
import select
import subprocess
import sys
import termios
import time


def exercise(alias, cancel):
    master, slave = pty.openpty()
    termios.tcsetwinsize(slave, (24, 80))
    initial = termios.tcgetattr(slave)
    child = subprocess.Popen([sys.argv[1], alias], stdin=slave, stdout=slave, stderr=slave,
                             env={**os.environ, 'HOME': '/nonexistent'})

    def expect(pattern):
        buf = b''
        deadline = time.monotonic() + 8
        while pattern not in buf:
            assert select.select([master], [], [], max(0, deadline - time.monotonic()))[0], buf[-400:]
            buf += os.read(master, 8192)

    try:
        expect(b'Atuin  /  Shell')
        os.write(master, b'\x1b[B')
        expect(b'Zellij  /  Sessions')
        os.write(master, b' ')
        expect(b'1 selected')
        if cancel:
            os.write(master, b' ')
            expect(b'0 selected')
            os.write(master, b'\x03')
        else:
            os.write(master, b'\r')
            expect(b'Install now? [y/N]')
            os.write(master, b'n\n')
            expect(b'Cancelled.')
        assert child.wait(timeout=4) == 0
        assert termios.tcgetattr(slave) == initial
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        os.close(master)
        os.close(slave)


exercise('menu', False)
exercise('setup', True)
