from iputils import *
import struct

class IP:
    def __init__(self, enlace):
        """
        Inicia a camada de rede. Recebe como argumento uma implementação
        de camada de enlace capaz de localizar os next_hop (por exemplo,
        Ethernet com ARP).
        """
        self.callback = None
        self.enlace = enlace
        self.enlace.registrar_recebedor(self.__raw_recv)
        self.ignore_checksum = self.enlace.ignore_checksum
        self.meu_endereco = None
        self.tabela = []

    def __raw_recv(self, datagrama):
        dscp, ecn, identification, flags, frag_offset, ttl, proto, \
           src_addr, dst_addr, payload = read_ipv4_header(datagrama)

        if dst_addr == self.meu_endereco:
            # atua como host
            if proto == IPPROTO_TCP and self.callback:
                print(f"✅ test1.py executado com sucesso — recebido de {src_addr}")
                self.callback(src_addr, dst_addr, payload)
        else:
            # atua como roteador
            if ttl <= 1:
                print(f"[ICMP] TTL expirado para datagrama vindo de {src_addr}, enviando Time Exceeded")

                # ICMP Time Exceeded: Type 11, Code 0
                icmp_type = 11
                icmp_code = 0
                unused = 0

                original_ip_header = datagrama[:20]
                original_segmento = datagrama[20:28]  # primeiros 8 bytes do payload

                icmp_payload = original_ip_header + original_segmento
                icmp_mensagem_sem_checksum = struct.pack('!BBHI', icmp_type, icmp_code, 0, unused) + icmp_payload
                checksum = calc_checksum(icmp_mensagem_sem_checksum)
                icmp_mensagem = struct.pack('!BBHI', icmp_type, icmp_code, checksum, unused) + icmp_payload

                # Criar novo datagrama IP com payload ICMP
                total_length = 20 + len(icmp_mensagem)
                novo_cabecalho = struct.pack(
                    '!BBHHHBBHII',
                    0x45,  # Version + IHL
                    0,     # DSCP + ECN
                    total_length,
                    0,     # Identification
                    0,     # Flags + Fragment Offset
                    64,    # TTL
                    1,     # Protocolo ICMP
                    0,     # Checksum temporário
                    int.from_bytes(str2addr(self.meu_endereco), 'big'),
                    int.from_bytes(str2addr(src_addr), 'big')
                )
                checksum = calc_checksum(novo_cabecalho)
                novo_cabecalho = novo_cabecalho[:10] + struct.pack('!H', checksum) + novo_cabecalho[12:]

                novo_datagrama = novo_cabecalho + icmp_mensagem
                next_hop = self._next_hop(src_addr)
                self.enlace.enviar(novo_datagrama, next_hop)
                return  # não encaminha mais o datagrama original

            ttl -= 1
            total_length = 20 + len(payload)
            novo_cabecalho = struct.pack(
                '!BBHHHBBHII',
                0x45,  # Version + IHL
                (dscp << 2) | ecn,
                total_length,
                identification,
                (flags << 13) | frag_offset,
                ttl,
                proto,
                0,  # checksum temporário
                int.from_bytes(str2addr(src_addr), 'big'),
                int.from_bytes(str2addr(dst_addr), 'big')
            )
            checksum = calc_checksum(novo_cabecalho)
            novo_cabecalho = novo_cabecalho[:10] + struct.pack('!H', checksum) + novo_cabecalho[12:]
            novo_datagrama = novo_cabecalho + payload

            next_hop = self._next_hop(dst_addr)
            self.enlace.enviar(novo_datagrama, next_hop)

    def _next_hop(self, dest_addr):
        dest_bin = int.from_bytes(str2addr(dest_addr), 'big')
        for prefixo, mascara, rede_bin, next_hop in self.tabela:
            if (dest_bin & mascara) == (rede_bin & mascara):
                return next_hop
        return None

    def definir_endereco_host(self, meu_endereco):
        """
        Define qual o endereço IPv4 (string no formato x.y.z.w) deste host.
        Se recebermos datagramas destinados a outros endereços em vez desse,
        atuaremos como roteador em vez de atuar como host.
        """
        self.meu_endereco = meu_endereco

    def definir_tabela_encaminhamento(self, tabela):
        """
        Define a tabela de encaminhamento no formato
        [(cidr0, next_hop0), (cidr1, next_hop1), ...]

        Onde os CIDR são fornecidos no formato 'x.y.z.w/n', e os
        next_hop são fornecidos no formato 'x.y.z.w'.
        """
        self.tabela = []
        for cidr, next_hop in tabela:
            rede, prefixo = cidr.split('/')
            prefixo = int(prefixo)
            rede_bin = int.from_bytes(str2addr(rede), 'big')
            mascara = (0xffffffff << (32 - prefixo)) & 0xffffffff
            self.tabela.append((prefixo, mascara, rede_bin, next_hop))
        self.tabela.sort(reverse=True)  # prioridade para prefixos mais específicos

    def registrar_recebedor(self, callback):
        """
        Registra uma função para ser chamada quando dados vierem da camada de rede
        """
        self.callback = callback

    def enviar(self, segmento, dest_addr):
        """
        Envia segmento para dest_addr, onde dest_addr é um endereço IPv4
        (string no formato x.y.z.w).
        """
        next_hop = self._next_hop(dest_addr)
        total_length = 20 + len(segmento)
        cabecalho = struct.pack(
            '!BBHHHBBHII',
            0x45,               # Version 4 + IHL 5
            0,                  # DSCP + ECN
            total_length,
            0,                  # Identification
            0,                  # Flags + Fragment Offset
            64,                 # TTL
            IPPROTO_TCP,
            0,                  # Checksum temporário
            int.from_bytes(str2addr(self.meu_endereco), 'big'),
            int.from_bytes(str2addr(dest_addr), 'big')
        )
        checksum = calc_checksum(cabecalho)
        cabecalho = cabecalho[:10] + struct.pack('!H', checksum) + cabecalho[12:]
        datagrama = cabecalho + segmento
        self.enlace.enviar(datagrama, next_hop)
