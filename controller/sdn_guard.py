import time
from pox.core import core
import pox.openflow.libopenflow_01 as of
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.arp import arp
from pox.lib.addresses import EthAddr

log = core.getLogger()

class SDNGuard(object):
    def __init__(self, dos_threshold=100, block_duration=60):
        self.mac_to_port = {}
        self.ip_to_mac = {}
        self.pkt_counts = {}
        self.window_start = time.time()
        self.blocked_macs = set()
        self.dos_threshold = dos_threshold
        self.block_duration = block_duration
        core.openflow.addListeners(self)

    def _handle_ConnectionUp(self, event):
        log.info("[SDN-GUARD] Switch s%s connecté et protégé.", event.dpid)

    def block_source_mac(self, connection, src_mac, reason):
        mac_str = str(src_mac)
        if mac_str in self.blocked_macs:
            return
        self.blocked_macs.add(mac_str)

        msg = of.ofp_flow_mod()
        msg.priority = 100
        msg.match.dl_src = EthAddr(mac_str)
        msg.hard_timeout = self.block_duration
        # Aucune action ajoutée => OpenFlow DROP tous les paquets de cette MAC
        connection.send(msg)
        log.warning("[BLOCAGE OPENFLOW] MAC %s bloquée pendant %ss | Raison : %s",
                    mac_str, self.block_duration, reason)

    def check_arp_spoofing(self, connection, packet):
        arp_pkt = packet.find('arp')
        if not arp_pkt:
            return False

        src_ip = str(arp_pkt.protosrc)
        src_mac = str(packet.src)

        if src_ip == "0.0.0.0":
            return False

        if src_ip in self.ip_to_mac:
            known_mac = self.ip_to_mac[src_ip]
            if known_mac != src_mac:
                log.error("[ALERTE ARP SPOOFING] Conflit détecté pour %s : MAC légitime %s != MAC reçue %s",
                          src_ip, known_mac, src_mac)
                self.block_source_mac(connection, packet.src, f"ARP Spoofing sur {src_ip}")
                return True
        else:
            self.ip_to_mac[src_ip] = src_mac
            log.info("[ARP TABLE] Association apprise : %s <-> %s", src_ip, src_mac)
        return False

    def check_dos_flood(self, connection, src_mac):
        now = time.time()
        if now - self.window_start >= 1.0:
            self.pkt_counts.clear()
            self.window_start = now

        mac_str = str(src_mac)
        self.pkt_counts[mac_str] = self.pkt_counts.get(mac_str, 0) + 1

        if self.pkt_counts[mac_str] > self.dos_threshold:
            log.error("[ALERTE DOS] Débit excessif détecté depuis %s (%d paquets/s > seuil %d)",
                      mac_str, self.pkt_counts[mac_str], self.dos_threshold)
            self.block_source_mac(connection, src_mac, "DoS Flood")
            return True
        return False

    def _handle_PacketIn(self, event):
        packet = event.parsed
        if not packet.parsed:
            return

        src_mac = packet.src
        dst_mac = packet.dst
        in_port = event.port

        # Ignorer le trafic d'une source déjà bloquée
        if str(src_mac) in self.blocked_macs:
            return

        # 1. Vérification ARP Spoofing
        if packet.type == ethernet.ARP_TYPE:
            if self.check_arp_spoofing(event.connection, packet):
                return

        # 2. Vérification DoS Flood
        if self.check_dos_flood(event.connection, src_mac):
            return

        # 3. Commutation L2 standard (Learning Switch)
        self.mac_to_port[src_mac] = in_port

        if dst_mac.is_multicast:
            self._flood(event)
        elif dst_mac in self.mac_to_port:
            out_port = self.mac_to_port[dst_mac]
            msg = of.ofp_flow_mod()
            msg.match = of.ofp_match.from_packet(packet, in_port)
            msg.idle_timeout = 10
            msg.hard_timeout = 30
            msg.priority = 10
            msg.actions.append(of.ofp_action_output(port=out_port))
            msg.data = event.ofp
            event.connection.send(msg)
        else:
            self._flood(event)

    def _flood(self, event):
        msg = of.ofp_packet_out()
        msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
        msg.data = event.ofp
        msg.in_port = event.port
        event.connection.send(msg)

def launch():
    core.registerNew(SDNGuard)
