"""IPv4 loopback listeners never need host discovery or reverse DNS."""

from http.server import HTTPServer
from socketserver import TCPServer, ThreadingMixIn


class LocalHTTPServer(HTTPServer):
    def server_bind(self):
        if self.server_address[0] != "127.0.0.1":
            raise ValueError("Use IPv4 loopback")
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class ThreadedLocalHTTPServer(ThreadingMixIn, LocalHTTPServer):
    daemon_threads = True
