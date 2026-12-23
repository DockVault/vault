"""What an SSH connection may make this server keep before it has signed in.

An SSH packet begins with its length, and paramiko reads as much as that says, up to 4 GiB, into one string: before
the keys are agreed, before anybody has signed in. The first line, with which a client says that it speaks SSH, had no
length at all, and its time began anew with every byte. PacketGuard is paramiko's own reader with these bounds:

- a packet has at most PACKET_BEFORE bytes until the connection has signed in (the longest of them carries a key and a
  signature, or the list of what the client can do), and PACKET_AFTER from then on. OpenSSH takes no longer one
  either; a client's SFTP request may be longer (rclone and FileZilla send up to 256 KiB) and comes in several;
- what comes before the client's own line, and that line, have at most LINE bytes and one time for all of it.

This leans on methods of paramiko's; tests/test_sftp_packet_guard.py runs them against its real transport.
"""
import socket
import time

import paramiko
from paramiko.packet import Packetizer

KiB = 1024
PACKET_BEFORE = 64 * KiB
PACKET_AFTER = 256 * KiB + 4 * KiB
LINE = 8 * KiB


class PacketGuard(Packetizer):
    signed_in = staticmethod(lambda: False)        # the transport's own is_authenticated, once it is made

    def __init__(self, sock):
        super().__init__(sock)
        self._line = 0
        self._line_ends = None

    def read_all(self, n, check_rekey=False):
        if n > PACKET_BEFORE and (n > PACKET_AFTER or not self.signed_in()):
            raise paramiko.SSHException("A packet longer than this server takes")
        return super().read_all(n, check_rekey)

    def readline(self, timeout):
        if self._line_ends is None:
            self._line_ends = time.monotonic() + timeout
        return super().readline(timeout)

    def _read_timeout(self, timeout):
        left = min(timeout, self._line_ends - time.monotonic())
        if left <= 0:
            raise socket.timeout()
        data = super()._read_timeout(left)
        self._line += len(data)
        if self._line > LINE:
            raise paramiko.SSHException("A first line longer than this server takes")
        return data
