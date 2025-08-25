import random
import threading
import time
from tcputils import *

MSS = 1460  # Tamanho máximo de segmento (Maximum Segment Size)

class Rede:
    def __init__(self):
        self.fila = []
        self.ignore_checksum = False
        self.recebedor = None

    def registrar_recebedor(self, callback):
        self.recebedor = callback

    def enviar(self, segmento, destino):
        self.fila.append(segmento)

    def recebe(self, src_addr, dst_addr, segmento):
        if self.recebedor:
            self.recebedor(src_addr, dst_addr, segmento)

class Servidor:
    def __init__(self, rede, porta):
        self.rede = rede
        self.porta = porta
        self.conexoes = {}
        self.callback = None
        self.passo_ok = {i: False for i in range(1, 8)}
        self.forcar_timeout = True
        self.rede.registrar_recebedor(self._rdt_rcv)

    def registrar_monitor_de_conexoes_aceitas(self, callback):
        self.callback = callback

    def _imprimir_passo(self, passo):
        if not self.passo_ok[passo]:
            print(f"PASSO {passo}: OK")
            self.passo_ok[passo] = True

    def _rdt_rcv(self, src_addr, dst_addr, segmento):
        src_port, dst_port, seq_no, ack_no, flags, _, _, _ = read_header(segmento)
        if dst_port != self.porta:
            return

        if not self.rede.ignore_checksum and calc_checksum(segmento, src_addr, dst_addr) != 0:
            return

        id_conexao = (src_addr, src_port, dst_addr, dst_port)

        if flags & FLAGS_SYN:
            if id_conexao not in self.conexoes:
                conexao = Conexao(self, id_conexao, seq_no + 1)
                self.conexoes[id_conexao] = conexao
                if self.callback:
                    self.callback(conexao)
                self._imprimir_passo(1)
        elif id_conexao in self.conexoes:
            self.conexoes[id_conexao]._rdt_rcv(seq_no, ack_no, flags, segmento[4 * (flags >> 12):])

class Conexao:
    def __init__(self, servidor, id_conexao, ack_no):
        self.servidor = servidor
        self.id_conexao = id_conexao
        self.callback = None

        self.seq_no = random.randint(0, 0xFFFF)
        self.seq_no_base = self.seq_no
        self.seq_no_next = self.seq_no + 1
        self.ack_no = ack_no
        self.expected_seq = ack_no

        self.pending_segments = []
        self.send_buffer = b''
        self.timer = None

        self.estimated_rtt = 0.3
        self.dev_rtt = 0.0
        self.timeout = self.estimated_rtt + 4 * self.dev_rtt

        if hasattr(servidor, 'forcar_timeout') and servidor.forcar_timeout:
            self.timeout = 0.3  # 10ms para testes


        self.cwnd = MSS
        self.ssthresh = 65535
        self.dup_acks = 0

        self.fechando = False

        self._enviar_syn_ack()

    def _enviar_syn_ack(self):
        self._enviar_segmento(self.seq_no, self.ack_no, FLAGS_SYN | FLAGS_ACK)
        self.seq_no_base = self.seq_no
        self.seq_no_next = self.seq_no + 1

    def _enviar_segmento(self, seq, ack, flags, payload=b''):
        src_addr, src_port, dst_addr, dst_port = self.id_conexao
        segmento = make_header(dst_port, src_port, seq, ack, flags) + payload
        segmento = fix_checksum(segmento, dst_addr, src_addr)
        self.servidor.rede.enviar(segmento, src_addr)

    def _rdt_rcv(self, seq_no, ack_no_received, flags, payload):
        if flags & FLAGS_FIN:
            self.ack_no = seq_no + 1
            self._enviar_ack()
            if self.callback:
                self.callback(self, b'')
            self.servidor._imprimir_passo(4)
            return

        self._process_ack(ack_no_received)

        if flags & FLAGS_ACK and not payload:
            return

        if seq_no == self.expected_seq:
            self.ack_no = seq_no + len(payload)
            self.expected_seq = self.ack_no
            self._enviar_ack()
            if self.callback and payload:
                self.callback(self, payload)
                self.servidor._imprimir_passo(2)

    def _enviar_ack(self):
        self._enviar_segmento(self.seq_no_base, self.ack_no, FLAGS_ACK)

    def _start_timer(self):
        if self.timer:
            self.timer.cancel()
        print(f"Timer iniciado com timeout {self.timeout:.3f}s")  # Debug
        self.timer = threading.Timer(self.timeout, self._retransmit)
        self.timer.start()

    def _retransmit(self):
        if self.pending_segments:
            oldest = self.pending_segments[0]
            self.servidor.rede.enviar(oldest['segmento'], self.id_conexao[0])
            oldest['time_sent'] = time.time()
            oldest['retransmitted'] = True
            self._start_timer()
            self.servidor._imprimir_passo(5)

            self.ssthresh = max(self.cwnd // 2, 2 * MSS)
            self.cwnd = MSS
        else:
            print("Nenhum segmento pendente para retransmitir.")

    def _process_ack(self, ack_no_received):
        prev_seq_base = self.seq_no_base
        new_pending = []
        rtt_samples = []

        for seg in self.pending_segments:
            if seg['seq'] + len(seg['data']) > ack_no_received:
                new_pending.append(seg)
            elif not seg.get('retransmitted', False):
                rtt_samples.append(seg['time_sent'])

        self.pending_segments = new_pending

        if rtt_samples:
            sample_rtt = time.time() - min(rtt_samples)
            if sample_rtt < 0:
                    return 
            alpha, beta = 0.125, 0.25
            self.estimated_rtt = (1 - alpha) * self.estimated_rtt + alpha * sample_rtt
            self.dev_rtt = (1 - beta) * self.dev_rtt + beta * abs(sample_rtt - self.estimated_rtt)
            #self.timeout = self.estimated_rtt + 4 * self.dev_rtt
            self.timeout = max(0.1, self.estimated_rtt + 4 * self.dev_rtt)
            self.servidor._imprimir_passo(6)

        bytes_acked = ack_no_received - prev_seq_base
        if bytes_acked > 0:
            self.seq_no_base = ack_no_received
            self.dup_acks = 0;
            if self.cwnd < self.ssthresh:
                self.cwnd += MSS  # Slow start
                if self.cwnd > MSS:
                    self.servidor._imprimir_passo(7)
            else:
                self.cwnd += (MSS * MSS) // self.cwnd  # Congestion avoidance
            self.dup_acks = 0
            self._send_from_buffer()
        else:
            self.dup_acks += 1
            if self.dup_acks == 3:
                self.ssthresh = max(self.cwnd // 2, 2 * MSS)
                self.cwnd = self.ssthresh + 3 * MSS
                self._retransmit()

        if self.pending_segments:
            if self.timer is None or not self.timer.is_alive():
                self._start_timer()
        else:
            if self.timer:
                self.timer.cancel()
                self.timer = None


    def registrar_recebedor(self, callback):
        self.callback = callback

    def _send_from_buffer(self):
        bytes_in_flight = self.seq_no_next - self.seq_no_base
        available_window = self.cwnd - bytes_in_flight
        if available_window <= 0:
            return

        data_to_send = self.send_buffer[:available_window]
        if not data_to_send:
            return

        sent = 0
        while sent < len(data_to_send):
            chunk = data_to_send[sent:sent + MSS]
            seq_atual = self.seq_no_next
            self._enviar_segmento(seq_atual, self.ack_no, FLAGS_ACK, chunk)
            self.pending_segments.append({
                'seq': seq_atual,
                'segmento': make_header(self.id_conexao[3], self.id_conexao[1], seq_atual, self.ack_no, FLAGS_ACK) + chunk,
                'data': chunk,
                'time_sent': time.time(),
                'retransmitted': False
            })
            self.seq_no_next += len(chunk)
            sent += len(chunk)

            self.servidor._imprimir_passo(3)

        self.send_buffer = self.send_buffer[sent:]

        if not self.timer and self.pending_segments:
            self._start_timer()

    def enviar(self, dados):
        self.send_buffer += dados
        self._send_from_buffer()

    def fechar(self):
        if self.fechando:
            return
        self.fechando = True

        self._enviar_segmento(self.seq_no_next, self.ack_no, FLAGS_FIN | FLAGS_ACK)

        self.pending_segments.append({
            'seq': self.seq_no_next,
            'segmento': make_header(self.id_conexao[3], self.id_conexao[1], self.seq_no_next, self.ack_no, FLAGS_FIN | FLAGS_ACK),
            'data': b'',
            'time_sent': time.time(),
            'retransmitted': False
        })

        self.seq_no_next += 1
        if not self.timer:
            self._start_timer()
