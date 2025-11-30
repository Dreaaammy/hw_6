#!/usr/bin/env python3
import sys
import os
import threading
import time
from scapy.all import *
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, ICMP, UDP
from scapy.layers.l2 import Ether

TARGET_DOMAIN = "kubik.music"
BASE_IP = "10.13.37"

SONG_LINES = [
    "kubik",
    "detka.ya.holodnyy.kubik",
    "kubik",
    "lyod.lyod.lyod.lyod.lyod.lyod.lyod.lyod",
    "holodnyy.kubik.lda",
    "kin.menya",
    "ya.holodnyy.kubik.lda",
    "kuryu.dur.ya.huligan",
    "duryu.dur.i.ubran.v.hlam",
    "kalamburim.huli.nam.kubikam",
    "kenty.v.stakanchikah.tut.i.tam",
    "devochki.pyut.cherez.trubochki",
    "v.klube.nakureno",
    "za.shchekoy.s.chupikom",
    "klyovo.byt.kubikom.eey",
    "ya.s.primesyu.love",
    "v.bokal.malyshki.chto.ne.vesela",
    "vypey.do.dna.menya",
    "so.vkusom.plameni",
    "guby.tvoi.tak.plenyat.eto.yad",
    "vypey.do.dna.menya.eto.talant",
    "na.yazyke.tayu.kak.tayet.vesna",
    "to.chto.ne.rastayet.vpitaet.desna",
    "i.nam.ne.do.sna",
    "ya.kubik.lda",
    "mne.nuzhny.golubi.prrra",
    "kidai.kubik.lda.novyy.syuda",
    "ne.bud.takoy.skovannoy.yaya",
    "ne.putay.s.kolotym.menya",
    "zvenyu.budto.kolokol.dzindzin",
    "byt.kubikom.holodno.uvi",
    "no.za.tvoey.shchekoy.teplo.i.zdorovo",
    "nyaryayu.v.kolu.i.dzhim.bim",
    "ya.verchus.na.yazyke",
    "i.u.vseh.na.ustah",
    "ostavlyayu.sladkiy.sled",
    "kogda.begu.po.gubam",
    "kogda.zakonchitsya.noch",
    "ya.rastvoryus.navsegda",
    "samyy.holodnyy",
    "kubik",
    "lda",
    "kin.menya",
    "holodnyy.kubik.lda",
    "kin.menya"
]


class TrapInterceptor:
    def __init__(self, i1, i2):
        self.iface1 = i1
        self.iface2 = i2
        self.running = True

    def verse_ip(self, n):
        return BASE_IP + "." + str(100 + n)

    def find_verse(self, domain):
        dom = domain.lower().replace("-", ".")
        idx = 0
        ln = len(SONG_LINES)
        while idx < ln:
            line = SONG_LINES[idx]
            if dom in line or dom.replace(".", "") in line.replace(".", ""):
                return idx
            idx += 1
        return -1

    def need_intercept(self, pkt):
        if pkt.haslayer(DNSQR):
            qn = pkt[DNSQR].qname.decode().rstrip(".")
            verse = self.find_verse(qn)
            if verse != -1 or TARGET_DOMAIN in qn:
                return True

        ip_l = pkt.getlayer(IP)
        return bool(ip_l and ip_l.dst.startswith(BASE_IP))

    def dns_response(self, pkt):
        qname = pkt[DNSQR].qname.decode().rstrip(".")
        idx = self.find_verse(qname)
        if TARGET_DOMAIN in qname:
            idx = len(SONG_LINES) - 1
        if idx < 0:
            return None

        rip = self.verse_ip(idx)
        return (
            Ether(src=pkt[Ether].dst, dst=pkt[Ether].src)
            / IP(src=pkt[IP].dst, dst=pkt[IP].src)
            / UDP(sport=pkt[UDP].dport, dport=pkt[UDP].sport)
            / DNS(
                id=pkt[DNS].id,
                qr=1,
                aa=1,
                qd=pkt[DNS].qd,
                an=DNSRR(rrname=pkt[DNSQR].qname, ttl=300, rdata=rip),
            )
        )

    def traceroute_response(self, pkt):
        ipL = pkt[IP]
        dst = ipL.dst
        ttl = ipL.ttl

        if not dst.startswith(BASE_IP):
            return None

        if ttl > len(SONG_LINES):
            src = dst
            icmp = ICMP(type=3, code=3)
        else:
            src = self.verse_ip(ttl - 1)
            icmp = ICMP(type=11, code=0)

        return (
            Ether(src=pkt[Ether].dst, dst=pkt[Ether].src)
            / IP(src=src, dst=ipL.src)
            / icmp
            / Raw(bytes(pkt[IP])[:28])
        )

    def process_packet(self, pkt, out_iface):
        answer = None
        try:
            if self.need_intercept(pkt):
                if pkt.haslayer(DNS) and pkt[DNS].qr == 0:
                    answer = self.dns_response(pkt)
                else:
                    if pkt.haslayer(IP) and (pkt.haslayer(UDP) or pkt.haslayer(ICMP)):
                        answer = self.traceroute_response(pkt)

            if answer is None:
                sendp(pkt, iface=out_iface, verbose=False)
            else:
                sendp(answer, iface=out_iface, verbose=False)

        except Exception:
            try:
                sendp(pkt, iface=out_iface, verbose=False)
            except:
                pass

    def sniff_loop(self, src, dst):
        sniff(iface=src, prn=lambda p: self.process_packet(p, dst), store=False)

    def run(self):
        t1 = threading.Thread(target=self.sniff_loop, args=(self.iface1, self.iface2), daemon=True)
        t2 = threading.Thread(target=self.sniff_loop, args=(self.iface2, self.iface1), daemon=True)

        t1.start()
        t2.start()

        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            self.running = False


def main():
    if len(sys.argv) != 3:
        sys.exit(1)
    if os.geteuid() != 0:
        sys.exit(1)

    TrapInterceptor(sys.argv[1], sys.argv[2]).run()


if __name__ == "__main__":
    main()
