import socket
import asyncio
from functools import partial

class Servidor:
    def __init__(self, porta):
        self.porta = porta
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('', porta))
        self.sock.listen(5)
        self.sock.setblocking(False)
        self.loop = asyncio.get_event_loop()
        self.callback = None

    def registrar_monitor_de_conexoes_aceitas(self, callback):
        self.callback = callback
        self.loop.create_task(self._aceitar_conexoes())

    async def _aceitar_conexoes(self):
        while True:
            conn, addr = await self.loop.sock_accept(self.sock)
            self.callback(Conexao((conn, addr)))

class Conexao:
    def __init__(self, accept_tuple):
        self.s, _ = accept_tuple
        self.s.setblocking(False)
        self.loop = asyncio.get_event_loop()
        self.callback = None

    def registrar_recebedor(self, callback):
        self.callback = callback
        self.loop.create_task(self._ler_dados())

    async def _ler_dados(self):
        while True:
            try:
                data = await self.loop.sock_recv(self.s, 8192)
                if not data:
                    self.fechar()
                    return
                self.callback(self, data)
            except ConnectionResetError:
                self.fechar()
                return

    def enviar(self, dados):
        self.loop.create_task(self._enviar_dados(dados))

    async def _enviar_dados(self, dados):
        await self.loop.sock_sendall(self.s, dados)

    def fechar(self):
        try:
            self.s.close()
        except:
            pass