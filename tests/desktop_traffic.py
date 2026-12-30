"""Network fixture for a single selected, non-elevated Windows test process."""
import json
from pathlib import Path
import socket
import sys
import time


def run(folder):
    assert folder.parent == Path("target").resolve() and folder.name.startswith(("gui05-","gui06-","gui07-","gui10-"))
    def wait(name):
        limit = time.monotonic() + 35
        while time.monotonic() < limit:
            if (folder / "end").exists():
                return False
            if (folder / name).exists():
                return True
            time.sleep(.03)
        raise TimeoutError(name)
    with socket.socket() as listener:
        listener.settimeout(2)
        listener.bind(("127.0.0.1",0))
        listener.listen(2)
        (folder/"listener").write_text(str(listener.getsockname()[1]))
        if not wait("go"):
            return
        ports=[]
        socket.getaddrinfo("localhost",None)
        for _ in range(4):
            with socket.socket() as client:
                client.settimeout(2)
                client.connect(listener.getsockname())
                with listener.accept()[0] as peer:
                    ports.append(client.getsockname()[1])
                    client.sendall(b"loopback")
                    assert peer.recv(16)==b"loopback"
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
            udp.settimeout(2)
            udp.bind(("127.0.0.1",0))
            udp.sendto(b"local",udp.getsockname())
            assert udp.recv(64)==b"local"
            (folder/"ports").write_text(json.dumps([ports,udp.getsockname()[1]]))
            wait("end")


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    run(Path(sys.argv[1]).resolve())
