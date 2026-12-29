"""A client in its own console: python ctrl_c_client.py CONFIG ctrl-c|wait.

Starts the gateway, makes one call that leaves a child process behind and prints the two
process ids. Then it sends Ctrl+C to the console, or waits to be killed.
"""

import ctypes
import os
import signal
import subprocess
import sys
import time

from helpers import call, lines

signal.signal(signal.SIGINT, lambda *_: None)
if os.name == "nt":  # a parent may have turned Ctrl+C off, and children inherit that
    ctypes.WinDLL("kernel32").SetConsoleCtrlHandler(None, False)
gateway = subprocess.Popen([sys.executable, "-m", "mcp_gateway", "--config", sys.argv[1]],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
gateway.stdin.write(lines(call("odd_act", {"do": "spawn"})))
gateway.stdin.flush()
print(gateway.stdout.readline().decode().strip(), flush=True)
if sys.argv[2] == "wait":
    time.sleep(60)
os.kill(0, signal.CTRL_C_EVENT if os.name == "nt" else signal.SIGINT)
print(gateway.wait(20), flush=True)
