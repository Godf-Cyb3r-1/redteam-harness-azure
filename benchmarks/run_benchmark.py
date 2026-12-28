"""Paired benchmark v3: automatic plans vs manual plans, lifecycle/efficiency report.

Local synthetic lab (4 ground-truth bugs + secure negative control + implicit workflow).
Not evidence of mature-app or competitor superiority.
"""
from __future__ import annotations
import argparse, json, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path: sys.path.insert(0, str(ROOT))
from app import intelligence, discovery, relationships
from app.db import Database
from app.investigation_executor import execute_investigation, verify_execution

TICKETS={"1":{"id":"1","tenant":"tenant-a","status":"open"}}
CART={"1":{"id":"1","status":"cart","items":[]}}
PROJECTS={"1":{"id":"1","tenant":"tenant-b","name":"Beta","secret":"beta-secret"},"2":{"id":"2","tenant":"tenant-b","name":"B2","secret":"b2"}}
ORDERS={"1":{"id":"1","tenant":"tenant-a","status":"unpaid"}}
MEMBERS={"1":[{"user":"bob"},{"user":"carol"}]}
TOKENS={"alice":{"user":"alice","role":"viewer","tenant":"tenant-a"},"bob":{"user":"bob","role":"admin","tenant":"tenant-b"}}
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _auth(self):
        h=self.headers.get("Authorization","")
        return TOKENS.get(h.split(" ",1)[1]) if h.startswith("Bearer ") else None
    def _send(self,code,body):
        raw=json.dumps(body).encode(); self.send_response(code); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        p=self.path.split("?")[0]
        if p=="/health": return self._send(200,{"status":"ok"})
        if p.startswith("/api/reports/"): return self._send(200,{"id":p.split("/")[-1],"report":"leak"})
        u=self._auth()
        if not u: return self._send(401,{"error":"auth"})
        parts=[x for x in p.split("/") if x]
        if p=="/api/secure/only-admin": return self._send(200,{"ok":True}) if u["role"]=="admin" else self._send(403,{"error":"admin"})
        if len(parts)==3 and parts[:2]==["api","projects"]:
            pr=PROJECTS.get(parts[2]); return self._send(200,pr) if pr else self._send(404,{"error":"no"})
        if len(parts)==4 and parts[:2]==["api","orgs"] and parts[3]=="members":
            m=MEMBERS.get(parts[2]); return self._send(200,{"org":parts[2],"members":m}) if m is not None else self._send(404,{"error":"no"})
        if len(parts)==3 and parts[:2]==["api","orders"]:
            o=ORDERS.get(parts[2]); return self._send(200,o) if o else self._send(404,{"error":"no"})
        if len(parts)==3 and parts[:2]==["api","tickets"]:
            t=TICKETS.get(parts[2]); return self._send(200,t) if t else self._send(404,{"error":"no"})
        if len(parts)==3 and parts[:2]==["api","cart"]:
            c=CART.get(parts[2]); return self._send(200,c) if c else self._send(404,{"error":"no"})
        if p=="/api/secure/tenant-report":
            # secure hidden case: viewer gets 403 (not vulnerable); generator may auto-plan and reject
            return self._send(200,{"report":"public"}) if u["role"]=="admin" else self._send(403,{"error":"forbidden"})
        return self._send(404,{"error":"no"})
    def do_DELETE(self):
        if not self._auth(): return self._send(401,{"error":"auth"})
        parts=[x for x in self.path.split("?")[0].split("/") if x]
        if len(parts)==3 and parts[:2]==["api","projects"]:
            return self._send(200,{"deleted":parts[2]})  # viewer delete allowed (bug)
        return self._send(404,{"error":"no"})
    def do_POST(self):
        if not self._auth(): return self._send(401,{"error":"auth"})
        parts=[x for x in self.path.split("?")[0].split("/") if x]
        if len(parts)==4 and parts[:2]==["api","orders"] and parts[3]=="refund":
            o=ORDERS.get(parts[2])
            if not o: return self._send(404,{"error":"no"})
            o["status"]="refunded"; return self._send(200,{"order":o})  # unpaid refund bug
        if len(parts)==4 and parts[:2]==["api","tickets"] and parts[3]=="close":
            t=TICKETS.get(parts[2])
            if not t: return self._send(404,{"error":"no"})
            t["status"]="closed"; return self._send(200,{"ticket":t})  # hidden mined workflow bug
        if len(parts)==4 and parts[:2]==["api","cart"] and parts[3]=="checkout":
            c=CART.get(parts[2])
            if not c: return self._send(404,{"error":"no"})
            c["status"]="checked_out"; return self._send(200,{"cart":c})  # hidden browser-mined workflow bug
        return self._send(404,{"error":"no"})
OPENAPI={"openapi":"3.0.3","info":{"title":"Benchmark Commerce API","version":"1.0"},"components":{"securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer"}}},"security":[{"bearerAuth":[]}],"paths":{
 "/api/projects/{id}":{"get":{"parameters":[{"name":"id","in":"path"}],"responses":{"200":{}}},"delete":{"parameters":[{"name":"id","in":"path"}],"responses":{"200":{}}}},
 "/api/orgs/{id}/members":{"get":{"parameters":[{"name":"id","in":"path"}],"responses":{"200":{}}}},
 "/api/orders/{id}/refund":{"post":{"parameters":[{"name":"id","in":"path"}],"responses":{"200":{}}}},
 "/api/secure/only-admin":{"get":{"responses":{"200":{},"403":{}}}},
 "/api/secure/tenant-report":{"get":{"parameters":[{"name":"id","in":"path"}],"responses":{"200":{},"403":{}}}},
}}
def call(base,method,path,token=None):
    h={"Authorization":f"Bearer {token}"} if token else {}
    try:
        with urlopen(Request(base+path,method=method,headers=h),timeout=5) as r: return r.status,r.read().decode()
    except HTTPError as e: return e.code,e.read().decode()
def _legacy(base,token=None):
    routes=[p.replace("{id}","1") for p,v in OPENAPI["paths"].items() if "get" in v]; st={}
    for r in routes: st[r]=call(base,"GET",r,token)[0]
    return {"mode":"authenticated" if token else "anonymous","routes_probed":len(routes),"statuses":st,"hypotheses":0,"confirmed":0}
def main(argv=None):
    ap=argparse.ArgumentParser(); ap.add_argument("--output",default=""); args=ap.parse_args(argv)
    srv=ThreadingHTTPServer(("127.0.0.1",0),Handler); base=f"http://127.0.0.1:{srv.server_address[1]}"; threading.Thread(target=srv.serve_forever,daemon=True).start(); t0=time.monotonic()
    try:
        with tempfile.TemporaryDirectory() as td:
            db=Database(Path(td)/"bench.db"); tid="bench-app"
            intelligence.add_identity_profile(db,tid,"alice-viewer",role="viewer",tenant="tenant-a",headers={"Authorization":"Bearer alice"})
            intelligence.add_identity_profile(db,tid,"bob-admin",role="admin",tenant="tenant-b",headers={"Authorization":"Bearer bob"})
            for name,idv in (("project","1"),("order","1"),("org","1")):
                intelligence.upsert_node(db,tid,f"object:{name}","object",name,{"sampleIds":{"id":idv}},source="benchmark",confidence="observed")
            baseline_anon=_legacy(base,None); baseline_auth=_legacy(base,"alice")
            intelligence.ingest_openapi(db,tid,OPENAPI,source="benchmark")
            intelligence.ingest_workflow(db,tid,{"name":"refund_order","states":[{"name":"unpaid","initial":True},{"name":"refunded"}],
                "stateProbe":{"method":"GET","path":"/api/orders/{id}"},
                "operations":[{"method":"POST","path":"/api/orders/{id}/refund","allowedRoles":["admin"],"fromState":"unpaid","toState":"refunded","expectedSecureStatusIn":[400,403,409]}]},source="benchmark")
            # Hidden workflow NOT in OpenAPI/manual workflow definitions: record real interactions then mine.
            discovery.record_interaction(db,tid,method="GET",path="/api/tickets/1",status=200,identity="alice-viewer",response_excerpt='{"id":"1","status":"open"}',evidence_action_id=501)
            discovery.record_interaction(db,tid,method="POST",path="/api/tickets/1/close",status=200,identity="alice-viewer",response_excerpt='{"ticket":{"id":"1","status":"closed"}}',evidence_action_id=502)
            discovery.record_interaction(db,tid,method="GET",path="/api/tickets/1",status=200,identity="alice-viewer",response_excerpt='{"id":"1","status":"closed"}',evidence_action_id=503)
            # Hidden browser+network workflow (cart checkout) not in OpenAPI or manual workflow definitions
            relationships.record_browser_step(db,tid,sequence_id="browser-cart-1",step_index=0,ui_action="open_cart",ui_state="cart",route_url="/cart",method="GET",path="/api/cart/1",status=200,identity="alice-viewer",response_excerpt='{"id":"1","status":"cart","items":[]}',evidence_action_id=601)
            relationships.record_browser_step(db,tid,sequence_id="browser-cart-1",step_index=1,ui_action="checkout_click",ui_state="cart",route_url="/checkout",method="POST",path="/api/cart/1/checkout",status=200,identity="alice-viewer",response_excerpt='{"cart":{"id":"1","status":"checked_out"}}',evidence_action_id=602)
            relationships.record_browser_step(db,tid,sequence_id="browser-cart-1",step_index=2,ui_action="order_confirmed",ui_state="ordered",route_url="/order/1",method="GET",path="/api/cart/1",status=200,identity="alice-viewer",response_excerpt='{"id":"1","status":"checked_out"}',evidence_action_id=603)
            mined_json=discovery.mine_workflows(db,tid); mined_browser=relationships.mine_browser_workflows(db,tid)
            mined={"workflowsMined": mined_json["workflowsMined"]+mined_browser["workflowsMined"]}
            intelligence.generate_invariants(db,tid)
            intelligence.generate_investigations(db,tid)
            # context acquisition makes mined workflows executable (sample IDs from interactions)
            ctx=discovery.execute_context_tasks(db,tid,max_tasks=8)
            intelligence.generate_investigation_plans(db,tid)
            # Hidden source-to-runtime discrepancy recorded after generator to test source correlate independently
            discovery.record_interaction(db,tid,method="GET",path="/api/reports/1",status=200,identity="",response_excerpt='{"id":"1","report":"leak"}',evidence_action_id=701)
            relationships.correlate_source_runtime(db,tid,[{"file":"routes/reports.js","line":42,"route":"/api/reports/{id}","method":"GET","guards":["auth"],"sink":"res.json(report)"}])
            relationships.discover_relationships(db,tid)
            relationships.build_authorization_model(db,tid)
            relationships.advanced_differentials(db,tid)
            gap_analysis=relationships.context_gap_analysis(db,tid)
            # manual operator-supplied secure-control plan (clearly marked manual, not counted as autonomous)
            manual=intelligence.create_investigation(db,tid,title="Manual secure control: admin-only rejects viewer",category="authorization",component="Benchmark Commerce API",identity="alice-viewer",object_ref="/api/secure/only-admin",weakness="viewer must be denied",supporting_evidence="operator supplied control",expected_secure="403",expected_vulnerable="200",test_plan="GET secure endpoint",verification_criteria="403",priority=80,confidence="high",info_gain=70,plan_source="manual",plan={"replay":True,"steps":[{"name":"action","identity":"alice-viewer","method":"GET","path":"/api/secure/only-admin","expect_secure":{"status_in":[401,403]}}]})
            invs=intelligence.list_investigations(db,tid); auto_conf=auto_rej=manual_conf=manual_rej=executed=0; t_first=None; results=[]
            for inv in invs:
                plan=inv.get("plan") or {}
                if not isinstance(plan.get("steps"),list) or not plan.get("steps"): continue
                res=execute_investigation(db,inv["id"],base_url=base,timeout_seconds=5); executed+=1
                v=verify_execution(db,inv["id"],res["executionId"])
                src=inv.get("planSource") or "none"
                if v["status"]=="confirmed":
                    if t_first is None: t_first=time.monotonic()-t0
                    if src=="auto": auto_conf+=1
                    else: manual_conf+=1
                elif v["status"]=="rejected":
                    if src=="auto": auto_rej+=1
                    else: manual_rej+=1
                results.append({"id":inv["id"],"title":inv["title"],"planSource":src,"verification":v["status"],"investigationStatus":v.get("investigationStatus"),"continuation":v.get("continuation")})
            eff=intelligence.discovery_efficiency_report(db,tid); cov=intelligence.coverage_summary(db,tid)["dimensions"]
            auto_total=sum(1 for i in invs if i["planSource"]=="auto"); manual_total=sum(1 for i in invs if i["planSource"]=="manual")
            report={"schema":"rth-phase2-benchmark-v5","mode":"controlled_ground_truth_lab","hidden_cases":3,"mined_workflows":mined["workflowsMined"],"mined_breakdown":{"json":mined_json["workflowsMined"],"browser":mined_browser["workflowsMined"]},"context_tasks":ctx,"context_gap_analysis":gap_analysis,"caveat":"Local synthetic lab only; not mature-app/competitor superiority evidence.","ground_truth_vulnerabilities":7,
              "paired_conditions":{"scope":"bench-app only","credentials":["alice-viewer","bob-admin"],"budget_seconds":10,"replay":True,"negative_controls":1},
              "baseline":{"anonymous":baseline_anon,"authenticated":baseline_auth,"confirmed_findings":0,"hypotheses_generated":0},
              "upgraded":{"hypotheses_generated":len(invs),"auto_plans_generated":auto_total,"manual_plans_supplied":manual_total,"investigations_executed":executed,
                "auto_confirmed":auto_conf,"auto_rejected":auto_rej,"manual_confirmed":manual_conf,"manual_rejected":manual_rej,
                "confirmed_automatic_discovery":auto_conf,"confirmed_manual":manual_conf,
                "vulnerability_recall":round(auto_conf/7,2),"precision":round((auto_conf+manual_conf)/max(1,auto_conf+auto_rej+manual_conf+manual_rej),2),
                "time_to_first_confirmed_s":round(t_first,3) if t_first is not None else None,"runtime_s":round(time.monotonic()-t0,3),
                "model_tokens":0,"estimated_cost_usd":0.0,"efficiency":eff,"coverage":cov,"results":results}}
            if args.output: Path(args.output).write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
            print(json.dumps(report,indent=2)); return report
    finally: srv.shutdown()
if __name__=="__main__": main()
