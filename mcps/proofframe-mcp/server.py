"""ProofFrame MCP: private, local, single-process stdio MCP server.

No external MCP SDK required. Only JSON-RPC responses go to stdout.
"""
from __future__ import annotations
import json
import os
import platform
import sys
import traceback
from typing import Any
import evidence
import win_capture
import browser_capture
import provenance

SERVER = {'name':'proofframe-mcp','version':evidence.VERSION}

def schema(properties, required=()):
    return {'type':'object','properties':properties,'required':list(required),'additionalProperties':False}

S = lambda typ, desc: {'type':typ,'description':desc}

TOOLS = [
    {'name':'doctor','description':'Inspect operating system, dependencies, output directory, and screenshot backend capabilities. Never modifies desktop focus.',
     'inputSchema':schema({})},
    {'name':'list_windows','description':'List existing top-level windows with HWND, visibility, minimized state, title, PID and DPI-aware dimensions. Read-only; never changes focus.',
     'inputSchema':schema({'include_hidden':S('boolean','Include hidden HWNDs (not evidence of a displayed window).'),'include_untitled':S('boolean','Also list untitled HWNDs.'),'title_contains':S('string','Optional case-insensitive title filter.')})},
    {'name':'capture_window','description':'Capture an existing non-minimized visible Windows HWND while occluded without raising, restoring, or focusing it. Returns HEADLESS_NO_WINDOW for hidden HWND. Blank/unrenderable output fails, not faked. Windows PrintWindow backend.',
     'inputSchema':schema({'hwnd':S('integer','Exact HWND from list_windows.'),'output_path':S('string','Optional absolute .png output path; must not already exist.'),'timeout_seconds':S('integer','PrintWindow worker timeout; default 12, maximum 30.')},('hwnd',))},
    {'name':'list_browser_tabs','description':'List already running Chromium/Edge CDP page targets from a localhost debugging port. Does not launch or activate browser tabs.',
     'inputSchema':schema({'port':S('integer','Existing localhost CDP port, default 9222.')})},
    {'name':'capture_browser_tab','description':'Capture screenshot directly from an existing Chrome/Edge CDP tab (works with headless browsers) without bringing it forward. Requires existing localhost remote debugging port.',
     'inputSchema':schema({'port':S('integer','Existing localhost CDP port, default 9222.'),'target_id':S('string','Existing tab id from list_browser_tabs.'),'title_contains':S('string','Optional unique title substring.'),'output_path':S('string','Optional PNG path.'),'full_page':S('boolean','Capture beyond viewport if supported by Chromium.')})},
    {'name':'render_terminal_log','description':'OPTIONAL ILLUSTRATION ONLY: render existing terminal log to image. Not a native screenshot, NEVER eligible for strict PoC packaging. Preserve raw logs as originals.',
     'inputSchema':schema({'file_path':S('string','Path to existing log file.'),'output_path':S('string','Optional absolute output PNG path.'),'title':S('string','Evidence heading.'),'last_lines':S('integer','Last N lines, 1..75 (default 35).'),'mask_pii':S('boolean','Mask email addresses and credentials (default true).')},('file_path',))},
    {'name':'render_proxy_flows','description':'OPTIONAL ILLUSTRATION ONLY: render actual JSONL into a labeled table PNG. This is NOT an original screenshot and is forbidden in strict PoC evidence packages. For PoCs use extract_original_flow_record or snapshot_original_source.',
     'inputSchema':schema({'file_path':S('string','Existing mitmproxy JSONL file.'),'output_path':S('string','Optional absolute PNG path.'),'host_filter':S('string','Optional host substring.'),'path_filter':S('string','Optional request path substring.'),'status_filter':S('string','Optional exact HTTP response code.'),'max_rows':S('integer','Number of displayed rows, 1..45.'),'focus_index':S('integer','Index among matching flows (use -1 for last). Includes request/response excerpt.'),'mask_pii':S('boolean','Redact credentials and personal emails, default true.')},('file_path',))},
    {'name':'annotate_image','description':'Annotate a copy of an existing PNG without altering original. Automatically retains original vs rendered provenance; annotating a generated image NEVER promotes it to an original screenshot.',
     'inputSchema':schema({'image_path':S('string','Existing screenshot or rendered evidence image.'),'output_path':S('string','Optional absolute new PNG output.'),'annotations':{'type':'array','minItems':1,'maxItems':80,'description':'Objects using kind=rectangle|ellipse|highlight|arrow|text|callout|blur|redact. Rectangles use x,y,width,height; arrows x1,y1,x2,y2; callout x,y,number,text. Optional color=red|yellow|blue|green|orange|cyan|purple|#RRGGBB, stroke, opacity, size. Blur and redact must have rectangle geometry. Coordinates are image pixels, not DPI logical window coordinates.','items':{'type':'object','additionalProperties':True}}},('image_path','annotations'))},
    {'name':'compare_evidence','description':'Build a side-by-side proof of impact from two existing screenshots, such as UI denied vs API HTTP 200. Scales to fit without cropping. Both sources remain unchanged.',
     'inputSchema':schema({'left_path':S('string','First screenshot.'),'right_path':S('string','Second screenshot.'),'output_path':S('string','Optional new PNG path.'),'title':S('string','Comparison title.'),'left_label':S('string','First screenshot caption.'),'right_label':S('string','Second screenshot caption.')},('left_path','right_path'))},
    {'name':'verify_image','description':'Check PNG dimensions, hash, byte size, whether the image is flat-colored/blank, and optional identical-image comparison.',
     'inputSchema':schema({'image_path':S('string','Image file to inspect.'),'compare_to':S('string','Optional prior image to flag byte-identical output.')},('image_path',))},
    {'name':'capture_poc','description':'PREFERRED PoC TOOL. Captures original pixels from existing window/browser, exports byte-exact original mitmproxy HTTP record, or copies real source files. NEVER renders a screenshot-like imitation and NEVER opens/focuses applications. Fails explicitly if original capture unavailable.',
     'inputSchema':schema({'target_type':{'type':'string','enum':['window','browser','mitmproxy_record','raw_source','external_screenshot'],'description':'Choose original evidence source: window/browser native pixels, raw mitmproxy flow record, original source bytes or externally supplied screenshot.'},
        'hwnd':S('integer','Existing visible non-minimized target HWND.'),
        'port':S('integer','Existing browser localhost CDP port.'),
        'target_id':S('string','Existing browser tab ID.'),
        'title_contains':S('string','Unique existing browser tab title substring.'),
        'file_path':S('string','Existing real source JSONL, HAR, LOG, HTTP or PNG (not PDF).'),
        'output_path':S('string','New output file path, never overwrite.'),
        'host_filter':S('string','Mitmproxy record host substring.'),'path_filter':S('string','Mitmproxy record path substring.'),
        'status_filter':S('string','Mitmproxy record HTTP status.'),'focus_index':S('integer','Mitmproxy record index (-1 latest).'),
        'application':S('string','Unverified external screenshot source application.'),
        'annotations':{'type':'array','items':{'type':'object','additionalProperties':True},'description':'Optional annotations applied ONLY to a captured PNG; original remains untouched.'}},('target_type',))},
    {'name':'snapshot_original_source','description':'PRIMARY ORIGINAL EVIDENCE: create a byte-for-byte snapshot of actual .jsonl, .har, .flow, .txt, .http or .log source bytes. No re-rendering, rewriting, or redaction. Strict PoC eligible; may contain secrets.',
     'inputSchema':schema({'file_path':S('string','Existing HTTP flow or terminal source file.'),'output_path':S('string','Optional new output path with the same extension.')},('file_path',))},
    {'name':'extract_original_flow_record','description':'PRIMARY ORIGINAL EVIDENCE: export one original JSONL row BYTE FOR BYTE with its SHA256 and byte offset. No synthetic screenshot, no fabricated fields, no JSON reserialization.',
     'inputSchema':schema({'file_path':S('string','Existing captured flows.jsonl.'),'output_path':S('string','Optional new .jsonl output path.'),'host_filter':S('string','Optional host substring.'),'path_filter':S('string','Optional path substring.'),'status_filter':S('string','Optional status.'),'focus_index':S('integer','Index within matches; -1 for latest (default).')},('file_path',))},
    {'name':'import_external_screenshot','description':'Preserve an existing real-world screenshot byte for byte (e.g. from Burp or mitmweb) without claiming ProofFrame captured it. Strict PoC packaging requires explicit allow_imported_external=true.',
     'inputSchema':schema({'file_path':S('string','Original external PNG path.'),'output_path':S('string','Optional new output path.'),'application':S('string','Name of application screenshot reportedly came from; unverified.')},('file_path',))},
    {'name':'inspect_provenance','description':'Check file SHA256, provenance sidecar, parent lineage, and eligibility for strict PoC packaging. Never treats rendered logs as real screenshots.',
     'inputSchema':schema({'file_path':S('string','Captured, imported or generated artifact.')},('file_path',))},
    {'name':'verify_evidence_package','description':'Verify a ProofFrame ZIP offline: SHA256 of all images/raw records, provenance sidecars, original parent hashes, and PoC no-rendering policy. No extraction or UI manipulation.',
     'inputSchema':schema({'file_path':S('string','Existing ProofFrame evidence ZIP.')},('file_path',))},
    {'name':'package_evidence','description':'STRICT DEFAULT: create PoC package from verified original captures, their annotated copies, and byte-exact raw sources only. Reject rendered/unknown visuals. For optional generated reference images, explicitly set purpose=reference.',
     'inputSchema':schema({'files':{'type':'array','items':{'type':'string'},'minItems':1,'maxItems':75},'output_path':S('string','Optional absolute ZIP path.'),'note':S('string','Short engagement note (avoid secrets).'),'include_raw':S('boolean','Required true to include raw original HTTP/log source files; default false.'),'purpose':{'type':'string','enum':['poc','reference'],'description':'poc(default) rejects renderings and unverifiable screenshots; reference allows explicitly illustrative generated files.'},'allow_imported_external':S('boolean','Explicitly accept external screenshot imported verbatim but not independently verified; default false.')},('files',))},
]


def dispatch_tool(name: str, args: dict) -> dict:
    if name=='doctor':
        try:
            from PIL import __version__ as pillow_version
        except ImportError:
            pillow_version='unavailable'
        return {'status':'OK','platform':platform.platform(),'windows_capture_available':os.name=='nt','occluded_window_backend':'Win32 PrintWindow (no focus)','wgc_backend':'not included in this build','minimized_or_hidden':'requires real source data; no synthetic GUI screenshots','browser_cdp':'available when Chromium/Edge already exposes localhost debugging','terminal_rendering':'available','mitmproxy_jsonl_rendering':'available','pillow':pillow_version,'output_directory':str(evidence.ROOT),'safe_policy':'never raise, restore, focus, or start applications', 'default_poc_policy':'Original screen captures and exact original raw bytes only. Rendered log images rejected.', 'provenance':'Local SHA256 sidecars with chain verification; not digitally signed'}
    if name=='list_windows':
        rows=win_capture.list_windows(bool(args.get('include_hidden',False)),bool(args.get('include_untitled',False)))
        query=str(args.get('title_contains','')).lower()
        rows=[r for r in rows if query in r['title'].lower()]
        return {'status':'OK','count':len(rows),'windows':rows[:250]}
    if name=='capture_window':
        return win_capture.capture_window(args['hwnd'],args.get('output_path'),args.get('timeout_seconds',12))
    if name=='list_browser_tabs':
        return browser_capture.list_browser_tabs(args.get('port',9222))
    if name=='capture_browser_tab':
        return browser_capture.capture_browser_tab(args.get('port',9222),args.get('target_id'),args.get('title_contains',''),args.get('output_path'),args.get('full_page',False))
    if name=='render_terminal_log':
        return evidence.render_terminal_log(args['file_path'],args.get('output_path'),args.get('title','Terminal evidence'),args.get('last_lines',35),args.get('mask_pii',True))
    if name=='render_proxy_flows':
        return evidence.render_proxy_flows(args['file_path'],args.get('output_path'),args.get('host_filter',''),args.get('path_filter',''),str(args.get('status_filter','')),args.get('max_rows',22),args.get('focus_index'),args.get('mask_pii',True))
    if name=='annotate_image':
        return evidence.annotate_image(args['image_path'],args['annotations'],args.get('output_path'))
    if name=='compare_evidence':
        return evidence.compare_evidence(args['left_path'],args['right_path'],args.get('output_path'),args.get('title','Evidence comparison'),args.get('left_label','Expected restriction'),args.get('right_label','Observed API result'))
    if name=='verify_image':
        return evidence.verify_image(args['image_path'],args.get('compare_to'))
    if name=='capture_poc':
        return evidence.capture_poc(args['target_type'],hwnd=args.get('hwnd'),port=args.get('port',9222),
          target_id=args.get('target_id'),title_contains=args.get('title_contains',''),
          file_path=args.get('file_path'),output_path=args.get('output_path'),
          host_filter=args.get('host_filter',''),path_filter=args.get('path_filter',''),
          status_filter=str(args.get('status_filter','')),focus_index=args.get('focus_index',-1),
          application=args.get('application','external application'),annotations=args.get('annotations'))
    if name=='snapshot_original_source':
        return evidence.snapshot_original_source(args['file_path'],args.get('output_path'))
    if name=='extract_original_flow_record':
        return evidence.extract_original_flow_record(args['file_path'],args.get('output_path'),args.get('host_filter',''),args.get('path_filter',''),str(args.get('status_filter','')),args.get('focus_index',-1))
    if name=='import_external_screenshot':
        return evidence.import_external_screenshot(args['file_path'],args.get('output_path'),args.get('application','external application'))
    if name=='inspect_provenance':
        return provenance.inspect(args['file_path'])
    if name=='verify_evidence_package':
        return evidence.verify_evidence_package(args['file_path'])
    if name=='package_evidence':
        return evidence.package_evidence(args['files'],args.get('output_path'),args.get('note',''),args.get('include_raw',False),args.get('purpose','poc'),args.get('allow_imported_external',False))
    raise ValueError('Unknown tool: '+str(name))


def _json_response(request_id: Any, payload=None, error=None):
    r={'jsonrpc':'2.0','id':request_id}
    if error:
        r['error']={'code':error[0], 'message':error[1]}
    else:
        r['result']=payload
    return r


def handle(request):
    if not isinstance(request,dict) or request.get('jsonrpc')!='2.0':
        return _json_response(request.get('id') if isinstance(request,dict) else None,error=(-32600,'Invalid JSON-RPC request'))
    method=request.get('method')
    req_id=request.get('id')
    if 'id' not in request:
        return None  # notifications, e.g. notifications/initialized
    if method=='initialize':
        req_ver=request.get('params',{}).get('protocolVersion','2025-11-25')
        chosen=req_ver if req_ver in ('2025-11-25','2025-06-18','2025-03-26','2024-11-05') else '2025-11-25'
        return _json_response(req_id,{'protocolVersion':chosen,'capabilities':{'tools':{'listChanged':False}},'serverInfo':SERVER,'instructions':'STRICT PoC: Use native screenshots (capture_window/capture_browser_tab), byte-exact raw sources (snapshot_original_source/extract_original_flow_record), optionally annotate originals; package_evidence purpose=poc. Rendered PNGs (render_*) are illustration only, never primary PoC screenshots, and rejected from PoC packages. Do not open/focus UI to fabricate screenshots.'})
    if method=='ping':
        return _json_response(req_id,{})
    if method=='tools/list':
        return _json_response(req_id,{'tools':TOOLS})
    if method=='tools/call':
        params=request.get('params',{})
        name=params.get('name')
        args=params.get('arguments',{})
        if not isinstance(args,dict):
            return _json_response(req_id,error=(-32602,'Tool arguments must be a JSON object'))
        try:
            names={x['name'] for x in TOOLS}
            if name not in names:
                return _json_response(req_id,error=(-32602,f'Unknown tool: {name}'))
            missing=[k for k in next(x for x in TOOLS if x['name']==name)['inputSchema']['required'] if k not in args]
            if missing:
                return _json_response(req_id,error=(-32602,f'Missing required arguments: {missing}'))
            result=dispatch_tool(name,args)
            error=bool(result.get('status') not in (None,'OK') or result.get('valid') is False)
            return _json_response(req_id,{'content':[{'type':'text','text':json.dumps(result,ensure_ascii=False,indent=2,default=str)}],'isError':error})
        except Exception as ex:
            # Do not leak local source content in an exception or stack trace.
            print(f'ProofFrame tool error {name}: {type(ex).__name__}: {ex}',file=sys.stderr,flush=True)
            return _json_response(req_id,{'content':[{'type':'text','text':json.dumps({'status':'ERROR','type':type(ex).__name__,'message':str(ex)})}],'isError':True})
    return _json_response(req_id,error=(-32601,f'Method not found: {method}'))


def main():
    for line in sys.stdin:
        try:
            if not line.strip():
                continue
            request=json.loads(line)
            response=handle(request)
        except json.JSONDecodeError:
            response=_json_response(None,error=(-32700,'Parse error'))
        except Exception as ex:
            print(f'ProofFrame MCP error: {type(ex).__name__}: {ex}',file=sys.stderr,flush=True)
            response=_json_response(None,error=(-32603,'Internal error'))
        if response is not None:
            sys.stdout.write(json.dumps(response,ensure_ascii=False,separators=(',',':'))+'\n')
            sys.stdout.flush()


if __name__=='__main__':
    main()
