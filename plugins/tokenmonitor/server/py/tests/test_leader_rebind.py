"""A restarted broker must get its port back while old connections linger."""

import os
import socket

import pytest

from tmon_mcp.leader import try_bind


@pytest.mark.skipif(os.name != "posix", reason="SO_REUSEADDR is POSIX-only here")
def test_rebinds_over_time_wait_but_never_steals():
    first = try_bind("127.0.0.1", 0)
    port = first.getsockname()[1]
    assert try_bind("127.0.0.1", port) is None, "a live broker keeps its port"

    client = socket.create_connection(("127.0.0.1", port))
    first.setblocking(True)
    served, _ = first.accept()
    served.close()  # the broker closes first, so TIME_WAIT is on its side
    client.recv(1)
    client.close()
    first.close()

    again = try_bind("127.0.0.1", port)
    assert again is not None, "the port is only held by a finished connection"
    again.close()
