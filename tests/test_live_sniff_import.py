"""Offline regression test for the live-mode scapy import."""
import importlib.util
import os
import sys
import types
import unittest

MODULE_PATH = os.path.join(os.path.dirname(__file__), '..', 'firmware',
                           'dns_spoof.py')


class TestLiveSniffImport(unittest.TestCase):
    def setUp(self):
        self._saved = {k: sys.modules.get(k) for k in ('scapy', 'scapy.all')}

    def tearDown(self):
        for k, v in self._saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v

    def test_run_live_resolves_sniff(self):
        calls = []
        stub = types.ModuleType('scapy.all')
        for name in ('Ether', 'IP', 'UDP', 'DNS', 'DNSQR', 'DNSRR', 'sendp'):
            setattr(stub, name, lambda *a, **k: None)

        def fake_sniff(**kwargs):
            calls.append(kwargs)

        stub.sniff = fake_sniff
        sys.modules['scapy'] = types.ModuleType('scapy')
        sys.modules['scapy.all'] = stub

        spec = importlib.util.spec_from_file_location('dns_spoof_live_test',
                                                      MODULE_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertTrue(mod._SCAPY)
        self.assertTrue(callable(mod.sniff))

        mod.os = types.SimpleNamespace(geteuid=lambda: 0)
        rc = mod.run_live('lo', 'example-lab.test', '192.0.2.200', timeout=0)
        self.assertEqual(rc, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]['iface'], 'lo')
        self.assertEqual(calls[0]['filter'], 'udp port 53')
        self.assertEqual(calls[0]['store'], 0)


if __name__ == '__main__':
    unittest.main()
