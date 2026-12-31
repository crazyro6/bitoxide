"""Fake mailbox for the tests: receives email on port 2525 and shows the last one on 2526.
It only listens on this computer and stores nothing on disk."""
import http.server
import socketserver
import threading

last = b""


class Mail(socketserver.StreamRequestHandler):
    def handle(self):
        global last
        self.wfile.write(b"220 mailbox\r\n")
        while line := self.rfile.readline():
            command = line[:4].upper()
            if command == b"DATA":
                self.wfile.write(b"354 go ahead\r\n")
                text = b""
                while (line := self.rfile.readline()) not in (b".\r\n", b""):
                    text += line
                last = text
                self.wfile.write(b"250 received\r\n")
            elif command == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"250 mailbox\r\n")


class Show(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(last)

    def log_message(self, *_):
        pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


threading.Thread(target=Server(("127.0.0.1", 2525), Mail).serve_forever).start()
Server(("127.0.0.1", 2526), Show).serve_forever()
