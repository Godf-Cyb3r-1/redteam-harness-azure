from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import evidence
base=Path(__file__).resolve().parent
terminal=evidence.render_terminal_log(str(base/'demo_terminal.log'),title='mitmdump | archived terminal output')
flows=evidence.render_proxy_flows(str(base/'demo_flows.jsonl'),focus_index=1)
annotated=evidence.annotate_image(flows['path'],[
    {'kind':'rectangle','x':332,'y':311,'width':113,'height':42,'color':'red','stroke':5},
    {'kind':'arrow','x1':1460,'y1':227,'x2':1020,'y2':355,'color':'yellow','stroke':8},
    {'kind':'callout','x':1260,'y':410,'number':1,'text':'Confirm unauthorized 200 response','color':'yellow','size':25}
])
print('REFERENCE / ILLUSTRATION ONLY: NOT A NATIVE SCREENSHOT OR PRIMARY POC')
print('Terminal:',terminal['path'])
print('Flows:',flows['path'])
print('Annotated:',annotated['path'])
