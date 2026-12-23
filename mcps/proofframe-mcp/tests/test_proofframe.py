import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from PIL import Image

BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE))
import evidence
import server
import browser_capture
import provenance
import install
import zipfile

class ProofFrameTests(unittest.TestCase):
    def setUp(self):
        self.work=tempfile.TemporaryDirectory()
        self.p=Path(self.work.name)
        self._old_root=evidence.ROOT
        evidence.ROOT=self.p

    def tearDown(self):
        evidence.ROOT=self._old_root
        self.work.cleanup()

    def test_mcp_initialize_and_tools(self):
        init=server.handle({'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25'}})
        self.assertEqual(init['result']['serverInfo']['name'],'proofframe-mcp')
        tools=server.handle({'jsonrpc':'2.0','id':2,'method':'tools/list'})['result']['tools']
        self.assertEqual(len(tools),17)
        self.assertTrue(all('inputSchema' in tool for tool in tools))
        self.assertTrue(all(tool['inputSchema']['type']=='object' for tool in tools))

    def test_stdio_exchanges_clean_json(self):
        msgs=[{'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25'}},
              {'jsonrpc':'2.0','method':'notifications/initialized'},
              {'jsonrpc':'2.0','id':2,'method':'tools/list'},
              {'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'doctor','arguments':{}}}]
        out=subprocess.run([sys.executable,str(BASE/'server.py')],input='\n'.join(json.dumps(x) for x in msgs)+'\n',capture_output=True,text=True,timeout=12)
        self.assertEqual(out.returncode,0,out.stderr)
        lines=[json.loads(line) for line in out.stdout.splitlines()]
        self.assertEqual(len(lines),3)
        self.assertEqual([i['id'] for i in lines],[1,2,3])
        self.assertEqual(json.loads(lines[2]['result']['content'][0]['text'])['status'],'OK')

    def test_terminal_render_preserves_source_and_redacts(self):
        logfile=self.p/'terminal.log'
        logfile.write_text('Authorization: Bearer exposed-value\nuser person@example.test\nGET 200 /api/path\n',encoding='utf-8')
        original=logfile.read_bytes()
        result=evidence.render_terminal_log(str(logfile),last_lines=5)
        self.assertEqual(result['status'],'OK')
        self.assertEqual(original,logfile.read_bytes())
        self.assertTrue(result['verify']['valid'])
        self.assertIn('exposed-value',logfile.read_text())
        self.assertEqual(result['source_sha256'],evidence.sha256(logfile))
        self.assertNotEqual(result['source_type'],'native_printwindow')
        self.assertEqual(evidence.safe_text('Authorization: Bearer abc'), 'Authorization: [REDACTED]')
        self.assertNotIn('person@example.test',evidence.safe_text('person@example.test'))
        self.assertNotIn('abcdef',evidence.safe_text('{\"access_token\":\"abcdef\"}'))
        self.assertNotIn('topsecret',evidence.safe_text('{\"response\":{\"body\":\"{\\\"password\\\":\\\"topsecret\\\"}\"}}'))

    def test_proxy_render_nested_flows_and_invalid(self):
        logfile=self.p/'flows.jsonl'
        records=[
            {'timestamp':'10:22:00','request':{'host':'example.test','method':'GET','path':'/a','headers':{'Cookie':'oops'}},'response':{'status_code':200}},
            {'timestamp':'10:23:00','method':'PUT','host':'example.test','path':'/b','status':403},
            {'timestamp':'10:24:00','method':'GET','host':'other.test','path':'/secret','status':200}
        ]
        logfile.write_text('\n'.join(json.dumps(x) for x in records)+'\nnot-json\n',encoding='utf-8')
        data=evidence.render_proxy_flows(str(logfile),host_filter='example.test',focus_index=0,max_rows=9)
        self.assertEqual(data['matches'],2)
        self.assertEqual(data['invalid_lines'],1)
        self.assertTrue(data['verify']['valid'])
        self.assertEqual(data['label'],'RENDERED FROM JSONL FLOWS')

    def test_annotation_preserves_source_and_applies_redaction_last(self):
        original=self.p/'capture.png'
        Image.new('RGB',(700,400),'white').save(original)
        checksum=evidence.sha256(original)
        result=evidence.annotate_image(str(original),[
            {'kind':'rectangle','x':50,'y':60,'width':500,'height':150,'color':'red'},
            {'kind':'arrow','x1':20,'y1':20,'x2':170,'y2':170,'color':'yellow'},
            {'kind':'callout','x':300,'y':250,'number':1,'text':'Test','color':'green'},
            {'kind':'redact','x':60,'y':80,'width':120,'height':75}
        ])
        self.assertEqual(checksum,evidence.sha256(original))
        with Image.open(result['path']) as im:
            self.assertEqual(im.getpixel((100,100)),(0,0,0))
        self.assertTrue(result['verify']['valid'])

    def test_image_verification_detects_blank(self):
        p=self.p/'blank.png'
        Image.new('RGB',(700,400),'black').save(p)
        result=evidence.verify_image(str(p))
        self.assertTrue(result['is_flat_color'])
        self.assertFalse(result['valid'])

    def test_existing_image_never_overwritten(self):
        p=self.p/'target.png'
        p.write_bytes(b'dont overwrite')
        with self.assertRaises(ValueError):
            evidence.make_path('capture',str(p))
        self.assertEqual(p.read_bytes(),b'dont overwrite')

    def test_package_raw_opt_in_and_hash_manifest(self):
        p=self.p/'proof.png'
        Image.new('RGB',(600,300),'blue').save(p)
        log=self.p/'raw.jsonl'
        log.write_text('{"Cookie":"secret"}\n',encoding='utf-8')
        with self.assertRaises(ValueError):
            evidence.package_evidence([str(p),str(log)])
        result=evidence.package_evidence([str(p)],note='test',purpose='reference')
        self.assertEqual(result['files_count'],1)
        self.assertEqual(result['manifest']['files'][0]['sha256'],evidence.sha256(p))

    def test_compare_evidence(self):
        p1=self.p/'left.png'; p2=self.p/'right.png'
        Image.new('RGB',(700,400),'red').save(p1)
        Image.new('RGB',(900,700),'blue').save(p2)
        r=evidence.compare_evidence(str(p1),str(p2))
        self.assertTrue(r['verify']['valid'])
        self.assertEqual(len(r['sources']),2)
        self.assertEqual(r['sources'][0]['sha256'],evidence.sha256(p1))

    def test_hidden_hwnd_refusal_non_windows(self):
        if os.name!='nt':
            with self.assertRaises(RuntimeError):
                import win_capture
                win_capture.list_windows()

    def test_mcp_stdio_real_render_and_annotation_calls(self):
        log=self.p/'capture.jsonl'
        log.write_text(json.dumps({'request':{'method':'GET','host':'example.test','path':'/api/list'},'response':{'status_code':200}})+'\n',encoding='utf-8')
        out=self.p/'result.png'
        annotate=self.p/'marked.png'
        msgs=[
            {'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25'}},
            {'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'render_proxy_flows','arguments':{'file_path':str(log),'output_path':str(out)}}}
        ]
        proc=subprocess.run([sys.executable,str(BASE/'server.py')],input='\n'.join(json.dumps(x) for x in msgs)+'\n',capture_output=True,text=True,timeout=12)
        self.assertEqual(proc.returncode,0,proc.stderr)
        rows=[json.loads(x) for x in proc.stdout.splitlines()]
        result=json.loads(rows[1]['result']['content'][0]['text'])
        self.assertEqual(result['status'],'OK')
        self.assertTrue(out.is_file())
        ann={'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'annotate_image','arguments':{'image_path':str(out),'output_path':str(annotate),'annotations':[{'kind':'rectangle','x':331,'y':276,'width':112,'height':45,'color':'red'}]}}}
        proc2=subprocess.run([sys.executable,str(BASE/'server.py')],input=json.dumps(ann)+'\n',capture_output=True,text=True,timeout=12)
        self.assertEqual(proc2.returncode,0,proc2.stderr)
        answer=json.loads(proc2.stdout)['result']
        self.assertFalse(answer['isError'])
        self.assertTrue(annotate.is_file())

    def test_browser_cdp_unavailable(self):
        result=browser_capture.list_browser_tabs(1)
        self.assertEqual(result['status'],'CDP_NOT_AVAILABLE')

    def test_json_api_error_unknown_tool(self):
        response=server.handle({'jsonrpc':'2.0','id':55,'method':'tools/call','params':{'name':'unknown','arguments':{}}})
        self.assertEqual(response['error']['code'],-32602)

    def test_rendered_images_never_enter_strict_poc_package(self):
        src=self.p/'flows.jsonl'
        src.write_text('{"method":"GET","host":"test.local","path":"/","status":200}\n',encoding='utf-8')
        r=evidence.render_proxy_flows(str(src))
        img=r['path']
        self.assertFalse(provenance.inspect(img)['poc_eligible'])
        with self.assertRaisesRegex(ValueError,'POC_REJECTED_NONORIGINAL'):
            evidence.package_evidence([img])
        ann=evidence.annotate_image(img,[{'kind':'rectangle','x':65,'y':210,'width':40,'height':30}])
        self.assertFalse(provenance.inspect(ann['path'])['poc_eligible'])
        with self.assertRaisesRegex(ValueError,'POC_REJECTED_NONORIGINAL'):
            evidence.package_evidence([ann['path']])
        pack=evidence.package_evidence([img,ann['path']],purpose='reference')
        self.assertEqual(pack['purpose'],'reference')
        self.assertFalse(pack['manifest']['files'][0]['poc_eligible'])

    def test_byte_exact_original_flow_extraction_and_package(self):
        src=self.p/'flows.jsonl'
        a=b'{"request":{"method":"GET","host":"example.test","path":"/other"},"response":{"status_code":403}}\r\n'
        b=b'{ "request": {"method": "GET", "host": "example.test", "path": "/hr/employees"}, "response": {"status_code": 200}, "headers": {"Cookie": "SECRET"} }\r\n'
        src.write_bytes(a+b)
        r=evidence.extract_original_flow_record(str(src),path_filter='/hr/employees')
        self.assertEqual(r['status'],'OK')
        self.assertEqual(Path(r['path']).read_bytes(),b)
        self.assertEqual(r['record_bytes'],len(b))
        self.assertTrue(provenance.inspect(r['path'])['primary_original'])
        with self.assertRaisesRegex(ValueError, 'include_raw'):
            evidence.package_evidence([r['path']])
        p=evidence.package_evidence([r['path']],include_raw=True)
        self.assertEqual(p['purpose'],'poc')
        with zipfile.ZipFile(p['path']) as z:
            self.assertTrue(any(x.startswith('provenance/') for x in z.namelist()))
            self.assertEqual(z.read('files/01_'+Path(r['path']).name),b)

    def test_snapshot_source_exact_no_generation(self):
        src=self.p/'original.har'
        raw=b'{ "records" : ["password: top secret"] }\n'
        src.write_bytes(raw)
        r=evidence.capture_poc('raw_source',file_path=str(src))
        self.assertEqual(r['status'],'OK')
        self.assertEqual(r['poc_policy'],'ORIGINAL_ONLY')
        self.assertEqual(Path(r['path']).read_bytes(),raw)
        self.assertEqual(r['provenance']['kind'],'verbatim_raw_source')
        p=evidence.package_evidence([r['path']],include_raw=True)
        self.assertEqual(p['manifest']['files'][0]['primary_original'],True)
        self.assertEqual(src.read_bytes(),raw)

    def test_poc_no_matching_http_flow_does_not_fabricate(self):
        src=self.p/'source.jsonl'
        src.write_text('{"method":"GET","host":"example.test","path":"/x","status":200}\n')
        r=evidence.capture_poc('mitmproxy_record',file_path=str(src),path_filter='/does-not-exist')
        self.assertEqual(r['status'],'NO_MATCHING_RAW_FLOW')
        self.assertEqual(r['poc_policy'],'CAPTURE_FAILED_NO_GENERATED_FALLBACK')
        self.assertNotIn('path',r)
        self.assertEqual(list(self.p.glob('*.png')),[])

    def test_original_screenshot_annotation_inherits_not_fabricated(self):
        original=self.p/'native.png'
        im=Image.new('RGB',(800,450),'white')
        from PIL import ImageDraw
        ImageDraw.Draw(im).rectangle((90,100,250,320),fill='blue')
        im.save(original)
        provenance.record(original,'native_screenshot','mock_platform_capture_test')
        ann=evidence.annotate_image(str(original),[{'kind':'arrow','x1':80,'y1':40,'x2':110,'y2':110}])
        self.assertTrue(provenance.inspect(ann['path'])['poc_eligible'])
        with self.assertRaisesRegex(ValueError,'POC_MISSING_PARENT_ARTIFACT'):
            evidence.package_evidence([ann['path']])
        pack=evidence.package_evidence([str(original),ann['path']])
        self.assertEqual(pack['files_count'],2)
        self.assertTrue(pack['manifest']['files'][0]['primary_original'])
        self.assertFalse(pack['manifest']['files'][1]['primary_original'])

    def test_content_tampering_rejected(self):
        src=self.p/'source.har'; src.write_bytes(b'\x01\x02\x03')
        r=evidence.snapshot_original_source(str(src))
        p=Path(r['path'])
        p.write_bytes(b'MODIFIED')
        self.assertFalse(provenance.inspect(p)['integrity_ok'])
        with self.assertRaisesRegex(ValueError,'POC_REJECTED_UNVERIFIED'):
            evidence.package_evidence([str(p)],include_raw=True)

    def test_parent_tampering_rejected(self):
        screenshot=self.p/'native.png'
        image=Image.new('RGB',(800,450),'white')
        from PIL import ImageDraw
        ImageDraw.Draw(image).rectangle((30,30,300,300),fill='blue')
        image.save(screenshot)
        provenance.record(screenshot,'native_screenshot','mock_platform_capture_test')
        ann=evidence.annotate_image(str(screenshot),[{'kind':'rectangle','x':40,'y':40,'width':110,'height':50}])
        screenshot.write_bytes(screenshot.read_bytes()+b'\x00')
        self.assertFalse(provenance.inspect(ann['path'])['integrity_ok'])

    def test_external_original_requires_explicit_opt_in(self):
        outside=self.p/'burp_export.png'
        image=Image.new('RGB',(900,530),'white')
        from PIL import ImageDraw
        ImageDraw.Draw(image).rectangle((30,40,600,240),fill='red')
        image.save(outside)
        imported=evidence.import_external_screenshot(str(outside),application='Burp Suite')
        self.assertEqual(provenance.inspect(imported['path'])['kind'],'imported_external_screenshot')
        self.assertEqual(evidence.sha256(outside),evidence.sha256(imported['path']))
        annotated=evidence.annotate_image(imported['path'],[{'kind':'rectangle','x':40,'y':55,'width':100,'height':60}])
        with self.assertRaisesRegex(ValueError,'POC_REJECTED_NONORIGINAL'):
            evidence.package_evidence([imported['path'],annotated['path']])
        pack=evidence.package_evidence([imported['path'],annotated['path']],allow_imported_external=True)
        self.assertEqual(pack['files_count'],2)
        self.assertTrue(pack['manifest']['files'][1]['accepted_under_external_opt_in'])

    def test_poc_package_must_include_actual_annotation_parent(self):
        first=self.p/'a.png'; second=self.p/'b.png'
        for src,fill in ((first,'red'),(second,'blue')):
            im=Image.new('RGB',(800,480),'white')
            from PIL import ImageDraw
            ImageDraw.Draw(im).rectangle((80,80,420,350),fill=fill)
            im.save(src)
            provenance.record(src,'native_screenshot','test_mock_platform_capture')
        marked=evidence.annotate_image(str(first),[{'kind':'rectangle','x':80,'y':80,'width':200,'height':200}])
        with self.assertRaisesRegex(ValueError,'POC_MISSING_PARENT_ARTIFACT'):
            evidence.package_evidence([str(second),marked['path']])
        result=evidence.package_evidence([str(first),marked['path']])
        self.assertEqual(result['purpose'],'poc')

    def test_original_and_rendered_mixed_poc_package_denied(self):
        src=self.p/'flows.jsonl'
        src.write_text('{"request":{"method":"GET","host":"example.test","path":"/"},"response":{"status_code":200}}\n')
        raw=evidence.snapshot_original_source(str(src))
        gen=evidence.render_proxy_flows(str(src))
        with self.assertRaisesRegex(ValueError,'POC_REJECTED_NONORIGINAL'):
            evidence.package_evidence([raw['path'],gen['path']],include_raw=True)

    def test_verify_bundle_catches_zip_tampering(self):
        source=self.p/'source.jsonl'
        source.write_bytes(b'{"request":{"method":"GET","host":"example.test","path":"/"},"response":{"status_code":200}}\n')
        raw=evidence.snapshot_original_source(str(source))
        pkg=evidence.package_evidence([raw['path']],include_raw=True)
        check=evidence.verify_evidence_package(pkg['path'])
        self.assertTrue(check['verified'])
        corrupt=self.p/'altered.zip'
        with zipfile.ZipFile(pkg['path']) as reader,zipfile.ZipFile(corrupt,'w') as writer:
            for entry in reader.infolist():
                payload=reader.read(entry.filename)
                if entry.filename.startswith('files/'):
                    payload+=b'EVIL CHANGE'
                writer.writestr(entry.filename,payload)
        result=evidence.verify_evidence_package(str(corrupt))
        self.assertFalse(result['verified'])
        self.assertTrue(any('SHA256 mismatch' in x for x in result['issues']))

    def test_untracked_image_rejected_by_default(self):
        screenshot=self.p/'unknown.png'
        Image.new('RGB',(800,450),'green').save(screenshot)
        with self.assertRaisesRegex(ValueError,'POC_REJECTED_UNVERIFIED'):
            evidence.package_evidence([str(screenshot)])

    def test_installer_idempotent_and_upgrade_safe(self):
        config=self.p/'opencode.json'
        config.write_text(json.dumps({'mcp':{'servers':{'winsight':{'command':['winsight.exe']}}}}))
        self.assertTrue(install.install(str(config)))
        data=json.loads(config.read_text())
        self.assertIn('winsight',data['mcp']['servers'])
        self.assertTrue(install.install(str(config)))
        self.assertIn('winsight',json.loads(config.read_text())['mcp']['servers'])
        data['mcp']['servers']['proofframe']['command']=['python','C:\\Users\\test\\proofframe-mcp\\server.py']
        config.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError,'--upgrade'):
            install.install(str(config))
        self.assertTrue(install.install(str(config),upgrade=True))
        self.assertIn('winsight',json.loads(config.read_text())['mcp']['servers'])

if __name__=='__main__':
    unittest.main()
