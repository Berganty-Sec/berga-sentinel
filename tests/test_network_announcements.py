"""Identificação por anúncios na rede (mDNS, SSDP, WS-Discovery, LLMNR, NetBIOS) e por fabricante."""

import asyncio
import ipaddress
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from berga_sentinel import scanner
from berga_sentinel.config import ScanConfig, load_config
from berga_sentinel.evidence import collect_network_evidence
from berga_sentinel.fingerprints import classify_device, client_device_type
from berga_sentinel.inventory import build_inventory
from berga_sentinel.models import Device, Evidence, ScanObservation, ScanSnapshot
from berga_sentinel.network_interface import _valid_profile
from berga_sentinel.oui import DEFAULT_OUI_PATH, _load_oui, lookup_vendor
from berga_sentinel.scanner import (_scan_async, announced_name, fetch_upnp_description,
                                    listen_for_announcements, mdns_browse_query,
                                    parse_announcement, parse_mdns_announcement,
                                    parse_netbios_announcement, parse_ssdp_announcement,
                                    parse_wsd_announcement, wsd_probe)


def _name(text: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".")) + b"\0"


def _record(owner: str, rtype: int, rdata: bytes) -> bytes:
    return _name(owner) + struct.pack(">HHIH", rtype, 0x8001, 120, len(rdata)) + rdata


def printer_mdns_response() -> bytes:
    answers = [
        _record("_ipp._tcp.local", 12, _name("HP LaserJet M404._ipp._tcp.local")),
        _record("HP LaserJet M404._ipp._tcp.local", 16,
                b"".join(bytes([len(item)]) + item for item in (b"txtvers=1", b"ty=HP LaserJet M404"))),
        _record("NPI1A2B3C.local", 1, bytes([192, 168, 1, 50])),
    ]
    return struct.pack(">HHHHHH", 0, 0x8400, 0, len(answers), 0, 0) + b"".join(answers)


def netbios_name(name: str, suffix: int = 0x00) -> bytes:
    raw = name.upper().encode().ljust(15, b" ") + bytes([suffix])
    return b"\x20" + b"".join(bytes((0x41 + (c >> 4), 0x41 + (c & 0x0F))) for c in raw) + b"\x00"


ROUTER_SSDP = (b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=100\r\nLOCATION: http://192.168.1.1:49153/gatedesc.xml\r\n"
               b"SERVER: Linux/3.18.21, UPnP/1.0, Portable SDK for UPnP devices/1.6.20\r\n"
               b"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:1::upnp\r\n\r\n")
CHROME_SSDP = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n"
               b"ST: urn:dial-multiscreen-org:service:dial:1\r\nUSER-AGENT: Chromium/128.0.6613.138 Windows\r\n\r\n")
PRINTER_WSD_HELLO = (b'<?xml version="1.0"?><soap:Envelope><soap:Header><wsa:Action>'
                     b'http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action></soap:Header>'
                     b'<soap:Body><wsd:Hello><wsd:Types>wsdp:Device wprt:PrintDeviceType</wsd:Types>'
                     b'</wsd:Hello></soap:Body></soap:Envelope>')


class AnnouncementParserTests(unittest.TestCase):
    def test_mdns_response_gives_printer_service_name_and_model(self):
        found = parse_mdns_announcement(printer_mdns_response())
        self.assertIn(("announce.mdns.service", "_ipp._tcp"), found)
        self.assertIn(("announce.mdns.model", "HP LaserJet M404"), found)
        self.assertIn(("announce.mdns.name", "NPI1A2B3C"), found)
        self.assertEqual(announced_name(found), ("NPI1A2B3C", "mDNS"))

    def test_mdns_queries_and_garbage_are_ignored(self):
        # Pergunta: só os tipos procurados, nunca como serviço oferecido.
        self.assertIn(("announce.mdns.query", "_ipp._tcp"), parse_mdns_announcement(mdns_browse_query()))
        self.assertFalse([k for k, _ in parse_mdns_announcement(mdns_browse_query()) if k != "announce.mdns.query"])
        self.assertEqual(parse_mdns_announcement(b"\x00\x00\x84\x00\x00\x00\x00\x05\x00\x00\x00\x00\xff"), [])
        self.assertEqual(parse_mdns_announcement(b""), [])

    def test_browse_query_asks_printer_services_with_and_without_unicast_bit(self):
        packet = mdns_browse_query()
        self.assertEqual(struct.unpack(">H", packet[4:6])[0], len(scanner.MDNS_BROWSE))
        self.assertIn(_name("_ipp._tcp.local") + b"\x00\x0c\x80\x01", packet)
        self.assertIn(_name("_ipp._tcp.local") + b"\x00\x0c\x00\x01", mdns_browse_query(False))

    def test_reverse_name_only_counts_when_the_device_speaks_about_itself(self):
        packets = scanner.mdns_reverse_queries([f"192.168.1.{i}" for i in range(1, 15)])
        self.assertEqual([struct.unpack(">H", p[4:6])[0] for p in packets], [12, 2])
        self.assertIn(_name("14.1.168.192.in-addr.arpa") + b"\x00\x0c\x00\x01", packets[1])
        answer = _record("102.1.168.192.in-addr.arpa", 12, _name("Android_RY8OTIXT.local"))
        reply = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0) + answer
        self.assertEqual(parse_mdns_announcement(reply, "192.168.1.102"),
                         [("announce.mdns.name", "Android_RY8OTIXT")])
        self.assertEqual(parse_mdns_announcement(reply, "192.168.1.50"), [])  # outro aparelho repetindo cache
        self.assertEqual(parse_announcement("mDNS", 5353, reply, "192.168.1.102"),
                         [("announce.mdns.name", "Android_RY8OTIXT")])

    def test_ssdp_router_reply_and_windows_browser_search(self):
        router = parse_ssdp_announcement(ROUTER_SSDP)
        self.assertIn(("announce.ssdp.st", "urn:schemas-upnp-org:device:InternetGatewayDevice:1"), router)
        self.assertIn(("announce.ssdp.location", "http://192.168.1.1:49153/gatedesc.xml"), router)
        chrome = parse_ssdp_announcement(CHROME_SSDP)
        self.assertIn(("announce.ssdp.user-agent", "Chromium/128.0.6613.138 Windows"), chrome)
        self.assertEqual(parse_ssdp_announcement(b"GET / HTTP/1.1\r\n\r\n"), [])

    def test_wsd_probe_and_hello_types(self):
        self.assertEqual(parse_wsd_announcement(wsd_probe("1234")),
                         [("announce.wsd.probe", "Procura dispositivos via WS-Discovery")])
        self.assertEqual(parse_wsd_announcement(PRINTER_WSD_HELLO),
                         [("announce.wsd.types", "wsdp:Device wprt:PrintDeviceType")])

    def test_netbios_datagram_and_registration_names(self):
        datagram = b"\x11\x02\x00\x01\xc0\xa8\x01\x65\x00\x8a\x00\x00\x00\x00" + netbios_name("DESKTOP-ABC123")
        self.assertEqual(parse_netbios_announcement(datagram, 138), [("netbios.announcement", "DESKTOP-ABC123")])
        registration = b"\x12\x34\x29\x10\x00\x01\x00\x00\x00\x00\x00\x01" + netbios_name("ESCRITORIO-PC")
        self.assertEqual(parse_netbios_announcement(registration, 137), [("netbios.announcement", "ESCRITORIO-PC")])
        query = b"\x12\x34\x01\x10\x00\x01\x00\x00\x00\x00\x00\x00" + netbios_name("OUTRO")
        self.assertEqual(parse_netbios_announcement(query, 137), [])  # pergunta é o nome procurado, não o próprio
        group = b"\x11\x02\x00\x01\xc0\xa8\x01\x65\x00\x8a\x00\x00\x00\x00" + netbios_name("WORKGROUP", 0x1D)
        self.assertEqual(parse_netbios_announcement(group, 138), [])

    def test_unicast_replies_are_recognised_by_content(self):
        self.assertIn(("announce.ssdp.location", "http://192.168.1.1:49153/gatedesc.xml"),
                      parse_announcement("resposta", 0, ROUTER_SSDP))
        self.assertIn(("announce.mdns.service", "_ipp._tcp"),
                      parse_announcement("resposta", 0, printer_mdns_response()))
        self.assertEqual(parse_announcement("LLMNR", 5355, b"\x00" * 20)[0][0], "announce.llmnr")


class FakeUdp:
    def __init__(self, packets=()):
        self.packets, self.sent, self.closed, self.options = list(packets), [], False, []

    def setsockopt(self, *args):
        self.options.append(args)

    def bind(self, address):
        self.bound = address

    def setblocking(self, flag):
        pass

    def sendto(self, data, target):
        self.sent.append((data, target))

    def recvfrom(self, size):
        if not self.packets:
            raise BlockingIOError
        return self.packets.pop(0)

    def close(self):
        self.closed = True


class ListenerTests(unittest.TestCase):
    def test_listener_collects_in_scope_announcements_and_asks_on_the_audited_interface(self):
        network = ipaddress.ip_network("192.168.1.0/24")
        ssdp = FakeUdp([(ROUTER_SSDP, ("192.168.1.1", 1900)), (CHROME_SSDP, ("192.168.1.100", 50586)),
                        (ROUTER_SSDP, ("10.9.9.9", 1900))])
        mdns = FakeUdp([(printer_mdns_response(), ("192.168.1.50", 5353))])
        asker = FakeUdp()
        listeners = {1900: ssdp, scanner.MDNS_PORT: mdns}

        def fake_select(read, *_):
            return [sock for sock in read if sock.packets], [], []
        with patch("berga_sentinel.scanner._open_listener", side_effect=lambda port, group, local: listeners.get(port)), \
             patch("berga_sentinel.scanner.socket.socket", return_value=asker), \
             patch("select.select", side_effect=fake_select):
            heard = listen_for_announcements(network, "192.168.1.100", 0.3, rounds=1,
                                             reverse_targets=["192.168.1.1", "192.168.1.100", "10.0.0.1"])
        self.assertEqual(set(heard), {"192.168.1.1", "192.168.1.50"})  # nem o próprio PC nem fora do escopo
        self.assertIn(("announce.mdns.service", "_ipp._tcp"), heard["192.168.1.50"])
        self.assertEqual(asker.bound, ("192.168.1.100", 0))
        self.assertIn((scanner.socket.IPPROTO_IP, scanner.socket.IP_MULTICAST_IF,
                       scanner.socket.inet_aton("192.168.1.100")), asker.options)
        self.assertEqual({target for _, target in asker.sent},
                         {("224.0.0.251", 5353), ("239.255.255.250", 1900), ("239.255.255.250", 3702)})
        reverse = [data for data, _ in asker.sent if b"in-addr" in data]
        self.assertEqual(len(reverse), 1)  # só o .1: nem o próprio PC nem fora do escopo
        self.assertIn(_name("1.1.168.192.in-addr.arpa"), reverse[0])
        self.assertNotIn(b"100\x01" + b"1\x03168", reverse[0])
        self.assertTrue(ssdp.closed and mdns.closed and asker.closed)

    def test_listener_stops_on_cancel(self):
        import threading
        cancel = threading.Event()
        cancel.set()
        with patch("berga_sentinel.scanner._open_listener", return_value=None), \
             patch("berga_sentinel.scanner.socket.socket", return_value=FakeUdp()):
            self.assertEqual(listen_for_announcements(ipaddress.ip_network("192.168.1.0/24"),
                                                      "192.168.1.100", 30, cancel), {})

    def test_upnp_description_only_from_the_announcing_device(self):
        class Response:
            status = 200

            def read(self, size):
                return (b"<root><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
                        b"<friendlyName>Roteador Sala</friendlyName><manufacturer>Nokia</manufacturer>"
                        b"<modelName>G-1425G-A</modelName></device></root>")

        class Connection:
            def __init__(self, host, port, timeout):
                self.target = (host, port)
                calls.append(self)

            def request(self, method, path, headers):
                self.path = (method, path)

            def getresponse(self):
                return Response()

            def close(self):
                pass
        calls = []
        with patch("http.client.HTTPConnection", Connection):
            found = fetch_upnp_description("192.168.1.1", "http://192.168.1.1:49153/gatedesc.xml")
            self.assertEqual(fetch_upnp_description("192.168.1.1", "http://203.0.113.5/x.xml"), [])
            self.assertEqual(fetch_upnp_description("192.168.1.1", "https://192.168.1.1/x.xml"), [])
        self.assertEqual(len(calls), 1)
        self.assertEqual((calls[0].target, calls[0].path), (("192.168.1.1", 49153), ("GET", "/gatedesc.xml")))
        self.assertIn(("announce.upnp.friendlyname", "Roteador Sala"), found)
        self.assertIn(("announce.upnp.modelname", "G-1425G-A"), found)
        # Fabricante + modelo vence o nome amigável (genérico em roteador de operadora).
        self.assertEqual(announced_name(found), ("Nokia G-1425G-A", "UPnP"))
        self.assertEqual(announced_name([("announce.upnp.friendlyname", "Sala")]), ("Sala", "UPnP"))
        self.assertEqual(announced_name([("announce.upnp.manufacturer", "HP"),
                                         ("announce.upnp.modelname", "HP LaserJet M404")]),
                         ("HP LaserJet M404", "UPnP"))


class ScanIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_announcements_reach_inventory_evidence_and_type(self):
        profile = _valid_profile("Ethernet", 7, "192.168.1.100", 29, "192.168.1.1")
        responses = [ScanObservation(f"192.168.1.{i}", False) for i in range(1, 7)]
        heard = {"192.168.1.1": parse_ssdp_announcement(ROUTER_SSDP),
                 "192.168.1.5": parse_mdns_announcement(printer_mdns_response())}
        heard["192.168.1.5"] = [item for item in heard["192.168.1.5"] if item[0] != "announce.mdns.name"]
        with patch("berga_sentinel.scanner.platform.system", return_value="Linux"), \
             patch("berga_sentinel.scanner.read_neighbor_table", return_value={}), \
             patch("berga_sentinel.scanner.probe_arp_network", return_value={
                 "192.168.1.1": ("50:02:38:24:5c:f0", "Respondendo"),
                 "192.168.1.3": ("40:8d:5c:85:4b:ea", "Respondendo"),
                 "192.168.1.5": ("00:11:22:33:44:55", "Respondendo")}), \
             patch("berga_sentinel.scanner.listen_for_announcements", return_value=heard) as listen, \
             patch("berga_sentinel.scanner.fetch_upnp_description",
                   return_value=[("announce.upnp.friendlyname", "Roteador Sala")]), \
             patch("berga_sentinel.scanner._resolve_name", new=AsyncMock(return_value=("Não identificado", ""))), \
             patch("berga_sentinel.scanner._probe_host_safely", new=AsyncMock(side_effect=responses)):
            snapshot = await _scan_async(profile.network, network_profile=profile)
        self.assertEqual(listen.call_args.args[1], "192.168.1.100")
        self.assertEqual(listen.call_args.args[2], 45.0)
        self.assertEqual(listen.call_args.args[5], ["192.168.1.1", "192.168.1.3", "192.168.1.5"])
        self.assertEqual(snapshot.observations[3].discovery_methods, [])  # .4 nada disse nem respondeu
        result = build_inventory(snapshot)
        with patch("berga_sentinel.evidence.collect_service_fingerprints", return_value=None):
            collect_network_evidence(result, snapshot)
        devices = {device.ip: device for device in result.devices}
        router, pc, printer = devices["192.168.1.1"], devices["192.168.1.3"], devices["192.168.1.5"]
        self.assertEqual((router.hostname, router.device_type), ("Roteador Sala", "Roteador (gateway da rede)"))
        self.assertEqual(router.mac_vendor, "Nokia Shanghai Bell Co., Ltd.")
        self.assertIn("announce.ssdp.st", [item.kind for item in router.evidence])
        self.assertEqual(pc.device_type, "Computador provável (Windows com firewall)")
        self.assertEqual(client_device_type(pc), "Computador (provavelmente Windows)")
        self.assertEqual(printer.device_type, "Impressora de rede provável")
        # O contrato enviado ao servidor não muda: os métodos continuam os mesmos.
        self.assertTrue(set(router.discovered_by) <= {"ARP", "ARP cache", "ICMP", "TCP", "LOCAL HOST"})

    async def test_device_heard_only_by_announcement_is_confirmed_by_arp(self):
        profile = _valid_profile("Ethernet", 7, "192.168.1.100", 30, "192.168.1.1")
        calls = []

        def arp(scope, source, name, workers, rounds=1, pause=1.0, targets=None):
            calls.append(targets)
            return {"192.168.1.2": ("3a:11:22:33:44:55", "Respondendo")} if targets == ["192.168.1.2"] and len(calls) > 2 else {}
        heard = {"192.168.1.2": [("announce.mdns.query", "_companion-link._tcp")]}
        with patch("berga_sentinel.scanner.platform.system", return_value="Windows"), \
             patch("berga_sentinel.scanner.read_neighbor_table", return_value={}), \
             patch("berga_sentinel.scanner.probe_arp_network", side_effect=arp), \
             patch("berga_sentinel.scanner.listen_for_announcements", return_value=heard), \
             patch("berga_sentinel.scanner._resolve_name", new=AsyncMock(return_value=("Não identificado", ""))), \
             patch("berga_sentinel.scanner._probe_host_safely",
                   new=AsyncMock(side_effect=[ScanObservation("192.168.1.1", False),
                                              ScanObservation("192.168.1.2", False)])):
            snapshot = await _scan_async(profile.network, network_profile=profile)
        self.assertEqual(calls[-1], ["192.168.1.2"])
        result = build_inventory(snapshot)
        with patch("berga_sentinel.evidence.collect_service_fingerprints", return_value=None):
            collect_network_evidence(result, snapshot)
        apple = {device.ip: device for device in result.devices}["192.168.1.2"]
        self.assertTrue(apple.is_active)
        self.assertEqual(apple.discovered_by, ["ARP"])
        self.assertEqual(apple.device_type, "Aparelho Apple provável (iPhone, iPad ou Mac)")

    async def test_listening_can_be_turned_off(self):
        from dataclasses import replace
        from berga_sentinel.config import DEFAULT_CONFIG
        profile = _valid_profile("Ethernet", 7, "192.168.1.100", 30, "192.168.1.1")
        config = replace(DEFAULT_CONFIG, scan=replace(DEFAULT_CONFIG.scan, passive_listen_seconds=0))
        with patch("berga_sentinel.scanner.platform.system", return_value="Linux"), \
             patch("berga_sentinel.scanner.read_neighbor_table", return_value={}), \
             patch("berga_sentinel.scanner.probe_arp_network", return_value={}), \
             patch("berga_sentinel.scanner.listen_for_announcements") as listen, \
             patch("berga_sentinel.scanner._probe_host_safely",
                   new=AsyncMock(side_effect=[ScanObservation("192.168.1.1", False),
                                              ScanObservation("192.168.1.2", False)])):
            await _scan_async(profile.network, network_profile=profile, config=config)
        listen.assert_not_called()

    async def test_listener_failure_does_not_break_the_scan(self):
        profile = _valid_profile("Ethernet", 7, "192.168.1.100", 30, "192.168.1.1")
        with patch("berga_sentinel.scanner.platform.system", return_value="Linux"), \
             patch("berga_sentinel.scanner.read_neighbor_table", return_value={}), \
             patch("berga_sentinel.scanner.probe_arp_network", return_value={}), \
             patch("berga_sentinel.scanner.listen_for_announcements", side_effect=OSError("sem multicast")), \
             patch("berga_sentinel.scanner._probe_host_safely",
                   new=AsyncMock(side_effect=[ScanObservation("192.168.1.1", False),
                                              ScanObservation("192.168.1.2", False)])):
            snapshot = await _scan_async(profile.network, network_profile=profile)
        self.assertEqual(len(snapshot.observations), 2)
        self.assertTrue(any("Escuta de anúncios" in error for error in snapshot.discovery_errors))


class ClassificationTests(unittest.TestCase):
    def classify(self, **kwargs):
        evidence = [Evidence(kind=kind, value=value, source="teste") for kind, value in kwargs.pop("said", [])]
        device = Device("192.168.1.20", evidence=evidence, **kwargs)
        classify_device(device)
        return device.device_type

    def test_types_from_announcements_vendor_and_role(self):
        cases = [
            ({"role": "Gateway", "mac_vendor": "Nokia Shanghai Bell Co., Ltd.", "open_ports": [80, 443],
              "operating_system": "Linux/Unix"}, "Roteador (gateway da rede)"),
            ({"role": "Gateway", "open_ports": [9100]}, "Roteador (gateway da rede)"),
            ({"mac_vendor": "GIGA-BYTE TECHNOLOGY CO.,LTD."}, "Computador provável (Windows com firewall)"),
            ({"mac_vendor": "Micro-Star INTL CO., LTD.", "open_ports": [22]}, "Computador provável"),
            ({"said": [("announce.mdns.service", "_ipp._tcp")]}, "Impressora de rede provável"),
            ({"said": [("announce.wsd.types", "wsdp:Device wprt:PrintDeviceType")]}, "Impressora de rede provável"),
            ({"mac_vendor": "Seiko Epson Corporation"}, "Impressora de rede provável"),
            ({"said": [("announce.ssdp.st", "urn:schemas-upnp-org:device:InternetGatewayDevice:1")]},
             "Roteador ou ponto de acesso Wi-Fi provável"),
            ({"mac_vendor": "TP-LINK TECHNOLOGIES CO.,LTD.", "open_ports": [80]},
             "Roteador ou ponto de acesso Wi-Fi provável"),
            ({"said": [("netbios.announcement", "ESCRITORIO")]}, "Windows provável"),
            ({"hostname": "DESKTOP-7Q2LK3M"}, "Windows provável"),
            ({"said": [("announce.ssdp.user-agent", "Chromium/128.0 Windows")]}, "Windows provável"),
            ({"said": [("announce.llmnr", "Pergunta nomes por LLMNR")]}, "Windows provável"),
            ({"said": [("announce.mdns.service", "_googlecast._tcp")], "mac_vendor": "Samsung Electronics"},
             "TV ou aparelho de mídia provável"),
            ({"hostname": "Galaxy-S23", "mac_vendor": "Samsung Electronics"}, "Android provável"),
            ({"said": [("announce.mdns.query", "_companion-link._tcp")], "mac_address": "3a:11:22:33:44:55"},
             "Aparelho Apple provável (iPhone, iPad ou Mac)"),
            ({"said": [("announce.mdns.query", "_ipp._tcp")], "mac_address": "3a:11:22:33:44:55"},
             "Celular ou tablet provável (MAC privado)"),
            ({"mac_vendor": "Motorola Mobility LLC, a Lenovo Company"}, "Android provável"),
            ({}, "Dispositivo de rede não classificado"),
        ]
        for kwargs, expected in cases:
            with self.subTest(kwargs=kwargs):
                self.assertEqual(self.classify(**kwargs), expected)

    def test_llmnr_alone_is_weaker_than_strong_windows_evidence(self):
        weak = Device("192.168.1.20", evidence=[Evidence("announce.llmnr", "x", "t")])
        strong = Device("192.168.1.21", evidence=[Evidence("announce.ssdp.server", "Microsoft-Windows/10.0 UPnP/1.0", "t")])
        classify_device(weak)
        classify_device(strong)
        self.assertLess(weak.device_type_confidence, strong.device_type_confidence)


class OuiDatabaseTests(unittest.TestCase):
    def test_bundled_database_is_the_full_ieee_registry(self):
        _load_oui.cache_clear()
        self.assertGreater(len(_load_oui(str(DEFAULT_OUI_PATH.resolve()), DEFAULT_OUI_PATH.stat().st_mtime)), 30000)
        self.assertEqual(lookup_vendor("40-8D-5C-85-4B-EA"), "GIGA-BYTE TECHNOLOGY CO.,LTD.")
        self.assertEqual(lookup_vendor("50:02:38:24:5c:f0"), "Nokia Shanghai Bell Co., Ltd.")
        self.assertEqual(lookup_vendor("04:7c:16:bc:a8:b4"), "Micro-Star INTL CO., LTD.")
        self.assertEqual(lookup_vendor("18:46:17:00:00:01"), "Samsung Electronics")  # nome curto curado mantido


class ConfigTests(unittest.TestCase):
    def test_passive_listen_seconds_bounds_and_toml(self):
        self.assertEqual(ScanConfig().passive_listen_seconds, 45.0)
        self.assertEqual(ScanConfig(passive_listen_seconds=0).passive_listen_seconds, 0)
        for bad in (-1, 301, True, "45"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ScanConfig(passive_listen_seconds=bad)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sentinel.toml"
            path.write_text("[scan]\npassive_listen_seconds = 20\n", encoding="utf-8")
            self.assertEqual(load_config(path).scan.passive_listen_seconds, 20)

    def test_example_config_parses(self):
        example = Path(__file__).resolve().parents[1] / "berga-sentinel.toml.example"
        self.assertEqual(load_config(example).scan.passive_listen_seconds, 45)
        from berga_sentinel.service_catalog import COMMON_PORTS
        self.assertEqual(sorted(load_config(example).scan.ports), sorted(COMMON_PORTS))


if __name__ == "__main__":
    unittest.main(verbosity=2)
