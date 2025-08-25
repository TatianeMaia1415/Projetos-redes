
# Caracteres especiais do SLIP
SLIP_END = b'\xc0'       # Delimitador de quadro
SLIP_ESC = b'\xdb'       # caractere de escape
SLIP_ESC_END = b'\xdc'   # representa byte 0xC0 em dados
SLIP_ESC_ESC = b'\xdd'   # representa byte 0xDB em dados


class CamadaEnlace:
    ignore_checksum = False

    def __init__(self, linhas_seriais):
        self.enlaces = {}
        self.callback = None
        for ip_outra_ponta, linha_serial in linhas_seriais.items():
            enlace = Enlace(linha_serial)
            self.enlaces[ip_outra_ponta] = enlace
            enlace.registrar_recebedor(self._callback)

    def registrar_recebedor(self, callback):
        self.callback = callback

    def enviar(self, datagrama, next_hop):
        self.enlaces[next_hop].enviar(datagrama)

    def _callback(self, datagrama):
        if self.callback:
            self.callback(datagrama)


class Enlace:
    def __init__(self, linha_serial):
        self.linha_serial = linha_serial
        self.linha_serial.registrar_recebedor(self.__raw_recv)
        self.callback = None
        self.buffer_recebimento = b''

    def registrar_recebedor(self, callback):
        self.callback = callback

    def enviar(self, datagrama):
        # PASSO 1: delimita o início e fim com SLIP_END 
        # PASSO 2: aplica escape para 0xC0 (SLIP_END) e 0xDB (SLIP_ESC)
        quadro = bytearray()
        quadro += SLIP_END

        for byte in datagrama:
            if byte == 0xC0:
                quadro += SLIP_ESC + SLIP_ESC_END  # escape para END
            elif byte == 0xDB:
                quadro += SLIP_ESC + SLIP_ESC_ESC  # escape para ESC
            else:
                quadro.append(byte)

        quadro += SLIP_END
        self.linha_serial.enviar(bytes(quadro))

    def __raw_recv(self, dados):
        # PASSO 3: trata fragmentação de quadros e múltiplos quadros
        self.buffer_recebimento += dados
        quadros = self.buffer_recebimento.split(SLIP_END)
        self.buffer_recebimento = quadros[-1]

        for quadro in quadros[:-1]:
            if not quadro:
                continue  # ignora datagramas vazios (do passo 3) 

            try:
                # PASSO 4: reverte sequências de escape para bytes originais
                datagrama = bytearray()
                i = 0
                while i < len(quadro):
                    byte = quadro[i:i+1]
                    if byte == SLIP_ESC:
                        i += 1
                        proximo = quadro[i:i+1]
                        if proximo == SLIP_ESC_END:
                            datagrama.append(0xC0)
                        elif proximo == SLIP_ESC_ESC:
                            datagrama.append(0xDB)
                        else:
                            raise ValueError("Sequência de escape não reconhecida")
                    else:
                        datagrama += byte
                    i += 1

                # PASSO 5: envia para camada superior com tratamento de exceções
                if datagrama and self.callback:
                    try:
                        self.callback(bytes(datagrama))
                    except Exception:
                        # mostra erro e limpa o buffer (do passo 5)
                        import traceback
                        traceback.print_exc()
            except Exception:
                import traceback
                traceback.print_exc()


