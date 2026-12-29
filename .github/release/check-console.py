"""Uses the console as a person would, in a pseudo-terminal: waits until it shows the server, opens and
closes the help with the keyboard, and leaves.

Usage: check-console.py <version> <command...>, with the server running on the Redis of EENGINE_REDIS
On Windows it needs pywinpty, elsewhere nothing.
"""

import os
import re
import shutil
import sys
import threading
import time

COLS, ROWS = 140, 40
PATIENCE = 30
WINDOWS = os.name == "nt"


class Program:
    """A program in a pseudo-terminal. `output` is everything it has written."""

    def __init__(self, command):
        self.output = ""
        self.answered = 0
        env = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor")
        if WINDOWS:
            import winpty

            self.process = winpty.PtyProcess.spawn(command, env=env, dimensions=(ROWS, COLS))
        else:
            import fcntl
            import pty
            import struct
            import termios

            self.pid, self.terminal = pty.fork()
            if self.pid == 0:
                fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
                os.execve(command[0], command, env)
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        while True:
            try:
                data = self.process.read(65536) if WINDOWS else os.read(self.terminal, 65536).decode("utf-8", "replace")
            except (EOFError, OSError):
                return
            if not data:
                return
            self.output += data
            # The question about the device attributes, which every terminal answers. The console waits for it
            asked = len(re.findall(r"\x1b\[0?c", self.output))
            if asked > self.answered:
                self.answered = asked
                self.send("\x1b[?62;22c")

    def send(self, text):
        if WINDOWS:
            self.process.write(text)
        else:
            os.write(self.terminal, text.encode())

    @property
    def text(self):
        """What was drawn, without the escape sequences and without spaces, which a terminal may skip over."""
        drawn = re.sub(r"\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|P[^\x1b]*\x1b\\|.)", "", self.output)
        return re.sub(r"\s", "", drawn)

    def wait(self):
        """The exit status, or None when the program does not end."""
        end = time.time() + PATIENCE
        while time.time() < end:
            if WINDOWS:
                if not self.process.isalive():
                    return self.process.exitstatus
            else:
                pid, status = os.waitpid(self.pid, os.WNOHANG)
                if pid:
                    return os.waitstatus_to_exitcode(status)
            time.sleep(0.05)
        return None


def main():
    version, program_file, *arguments = sys.argv[1:]
    program_file = shutil.which(program_file) or program_file
    program = Program([os.path.abspath(program_file), *arguments, "console"])

    def fail(message):
        print(f"::error::{message}")
        print(repr(program.output[-3000:]))
        sys.exit(1)

    def expect(what, text):
        end = time.time() + PATIENCE
        while re.sub(r"\s", "", text) not in program.text:
            if time.time() > end:
                fail(what)
            time.sleep(0.05)
        # The next key is not part of what the last one did
        time.sleep(0.4)

    expect("The console did not draw its list of actions", "What do you need to do?")
    expect("The console did not find the running server", f"{version}, running")
    # F1
    program.send("\x1bOP")
    expect("F1 did not open the help", "The console is for what the web interface can not do")
    program.send("\x1b")
    time.sleep(0.4)
    # Alt+X
    program.send("\x1bx")
    status = program.wait()
    if status != 0:
        fail(f"Alt+X did not end the console, exit status {status}")
    print("the console draws, reads the database, takes keys and ends")


main()
