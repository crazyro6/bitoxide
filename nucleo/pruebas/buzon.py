"""Buzon falso para las pruebas: recibe correo en el puerto 2525 y ensena el ultimo en el 2526.
Solo escucha en este equipo y no guarda nada en disco."""
import http.server
import socketserver
import threading

ultimo = b""


class Correo(socketserver.StreamRequestHandler):
    def handle(self):
        global ultimo
        self.wfile.write(b"220 buzon\r\n")
        while linea := self.rfile.readline():
            orden = linea[:4].upper()
            if orden == b"DATA":
                self.wfile.write(b"354 adelante\r\n")
                texto = b""
                while (linea := self.rfile.readline()) not in (b".\r\n", b""):
                    texto += linea
                ultimo = texto
                self.wfile.write(b"250 recibido\r\n")
            elif orden == b"QUIT":
                self.wfile.write(b"221 adios\r\n")
                return
            else:
                self.wfile.write(b"250 buzon\r\n")


class Ver(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(ultimo)

    def log_message(self, *_):
        pass


class Servidor(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


threading.Thread(target=Servidor(("127.0.0.1", 2525), Correo).serve_forever).start()
Servidor(("127.0.0.1", 2526), Ver).serve_forever()
