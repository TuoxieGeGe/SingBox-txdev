import copy, os, pathlib, subprocess, tempfile, unittest, uuid
import manager as m
import managed_agent as a

class ManagedTest(unittest.TestCase):
    def test_clone_and_revoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            m.ROOT=pathlib.Path(tmp); a.ROOT=m.ROOT
            m.CORE=os.environ.get("SINGBOX_TEST_BINARY","sing-box")
            v,vs=m.reality_entry("test-v",46321,"::")
            h,hs=m.hy_entry("test-h",46322,"::")
            n={"name":"HK","kind":"本机","addresses":{"4":"192.0.2.1","6":"2001:db8::1"},"inbounds":[v,h],"share":[vs,hs]}
            before=copy.deepcopy(n)
            settings={"entries":[{"tag":"test-v","name":"HK","port":46331,"public_port":46341},{"tag":"test-h","name":"HK","port":46332,"public_port":46342}]}
            items,selected=a.catalog(settings,[n])
            self.assertEqual(n,before)
            for item in items:
                self.assertEqual(len(item["links"]),2)
                self.assertTrue(all(a.MARKER in l for l in item["links"]))
            self.assertNotIn(vs["uuid"],str(items))
            self.assertNotIn(hs["password"],str(items))
            u1,u2=str(uuid.uuid4()),str(uuid.uuid4())
            cred1,cred2=str(uuid.uuid4()),str(uuid.uuid4())
            rows=[{"node":tag,"id":uid,"credential":cred} for tag in selected for uid,cred in [(u1,cred1),(u2,cred2)]]
            snap={"leaseSeconds":30,"users":rows,"agentId":"x"}
            cfg=a.build_config(selected,[n],snap,"x")
            dest=m.ROOT/"test.json";m.atomic(dest,cfg)
            subprocess.run([m.CORE,"check","-c",str(dest)],check=True,capture_output=True)
            self.assertEqual([i["listen_port"] for i in cfg["inbounds"]],[46331,46332])
            self.assertIn(cred1,str(cfg)); self.assertIn(cred2,str(cfg))
            self.assertNotIn(vs["uuid"],str(cfg)); self.assertNotIn(hs["password"],str(cfg))
            snap["users"]=[r for r in rows if r["id"]!=u1]
            cfg=a.build_config(selected,[n],snap,"x")
            self.assertNotIn(cred1,str(cfg)); self.assertIn(cred2,str(cfg))
            m.atomic(dest,cfg)
            subprocess.run([m.CORE,"check","-c",str(dest)],check=True,capture_output=True)
            snap["users"]=[]
            self.assertIsNone(a.build_config(selected,[n],snap,"x"))
            self.assertEqual(n,before)
            with self.assertRaises(ValueError):a.build_config(selected,[n],snap,"other")
            snap["users"]=[{"node":"not-here","id":u1,"credential":cred1}]
            with self.assertRaises(ValueError):a.build_config(selected,[n],snap,"x")
if __name__=="__main__":unittest.main()
