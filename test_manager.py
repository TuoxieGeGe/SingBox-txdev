import tempfile, pathlib, json, subprocess, unittest, uuid, copy, socket, os
import manager as m
from unittest.mock import patch
from urllib.parse import unquote, urlsplit

class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        m.ROOT=pathlib.Path(self.tmp.name)
        m.STATE=m.ROOT/"nodes.json"
        m.CONFIG=m.ROOT/"config.json"
        m.CORE=os.environ.get("SINGBOX_TEST_BINARY","sing-box")
    def tearDown(self): self.tmp.cleanup()
    def check(self,nodes):
        path=m.ROOT/"test.json"
        m.atomic(path,m.config(nodes))
        subprocess.run([m.CORE,"check","-c",str(path)],check=True,capture_output=True)
    def test_empty(self): self.check([])
    def test_direct_relay_append_delete(self):
        v,vs=m.reality_entry("tx-test-v",46321,"::")
        h,hs=m.hy_entry("tx-test-h",46322,"::")
        n={"name":"本机","kind":"本机","addresses":{"4":"192.0.2.10","6":"2001:db8::10"},"inbounds":[v,h],"share":[vs,hs]}
        self.check([n]); self.assertEqual(len(m.links(n)),4)
        before=copy.deepcopy(n)
        ri,rs=m.reality_entry("tx-remote-v",46323,"::")
        uri=m.links(n)[0]
        out=m.parse_vless(uri,"tx-remote-out")
        r={"name":"中转","kind":"中转","addresses":{"4":"192.0.2.11"},"inbounds":[ri],"share":[rs],"outbound":out}
        self.check([n,r]); self.assertEqual(n,before)
        self.assertEqual(len(m.config([n,r])["inbounds"]),3)
        self.assertEqual(m.config([n,r])["route"]["rules"][0]["outbound"],"tx-remote-out")
        ri2,rs2=m.reality_entry("tx-remote-v2",46324,"::")
        r2={"name":"中转2","kind":"中转","addresses":{"4":"192.0.2.12"},"inbounds":[ri2],"share":[rs2],"outbound":m.parse_vless(uri,"tx-remote-out2")}
        self.check([n,r,r2]); self.assertEqual(len(m.config([n,r,r2])["route"]["rules"]),2)
        self.assertEqual(len(m.config([n,r,r2])["inbounds"]),4)
        self.check([n,r2]); self.check([r]); self.check([n])
        self.assertIn("[2001:db8::10]",m.links(n)[2])
    def test_automatic_name(self):
        with patch("builtins.input",return_value=""):
            n,seq=m.name_prompt([])
            self.assertEqual((n,seq),("VLESS + HY2",1))
            n2,seq2=m.name_prompt([{"name":n,"auto_seq":seq}],True)
            self.assertEqual((n2,seq2),("VLESS 02",2))
        v,vs=m.reality_entry("auto-test-v",46325,"::")
        node={"name":n,"auto_seq":seq,"addresses":{"4":"192.0.2.10"},"inbounds":[v],"share":[vs]}
        self.assertEqual(unquote(urlsplit(m.links(node)[0]).fragment),"VLESS | IPv4")
    def test_ai_rules_only_direct(self):
        v,vs=m.reality_entry("tx-direct",46325,"::")
        h,hs=m.hy_entry("tx-hy",46326,"::")
        n={"name":"本机","kind":"本机","addresses":{"4":"192.0.2.10"},"inbounds":[v,h],"share":[vs,hs]}
        ri,rs=m.reality_entry("tx-relay",46327,"::")
        link=m.links(n)[0]
        r={"name":"中转","kind":"中转","addresses":{"4":"192.0.2.11"},"inbounds":[ri],"share":[rs],"outbound":m.parse_vless(link,"tx-relay-out")}
        ai={"name":"AI 分流","kind":"AI","inbounds":[],"addresses":{},"share":[],"outbound":m.parse_vless(link,m.AI_TAG)}
        before=copy.deepcopy([n,r])
        c=m.config([n,r,ai]); self.check([n,r,ai])
        self.assertEqual([n,r],before)
        self.assertEqual(c["route"]["rules"][0]["inbound"],"tx-relay")
        self.assertEqual(c["route"]["rules"][1]["action"],"sniff")
        self.assertEqual(c["route"]["rules"][2]["inbound"],["tx-direct","tx-hy"])
        self.assertEqual(c["route"]["rules"][2]["outbound"],m.AI_TAG)
        self.assertEqual(c["route"]["final"],"direct")
        self.assertEqual(c["route"]["rule_set"][0]["update_interval"],"24h")
        self.assertTrue(c["experimental"]["cache_file"]["enabled"])
        self.assertNotIn("rule_set",m.config([n,r])["route"])
        self.assertNotIn("rule_set",m.config([r,ai])["route"])
    def test_parse_reject(self):
        with self.assertRaises(ValueError): m.parse_vless("vless://wrong@host:443?security=tls","x")

if __name__=="__main__": unittest.main()
