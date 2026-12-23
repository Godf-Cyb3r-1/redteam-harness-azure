"""Safe OpenCode v2 configuration update: preserve all existing servers and settings."""
import json
import os
import shutil
import sys
from datetime import datetime
from pathlib import Path


def install(config_path=None, *, upgrade=False):
    if config_path:
        config=Path(config_path).expanduser().resolve()
    else:
        config=Path.home()/'.config'/'opencode'/'opencode.json'
    config.parent.mkdir(parents=True,exist_ok=True)
    source=Path(__file__).resolve().parent/'server.py'
    if not source.is_file():
        raise FileNotFoundError(source)
    if config.exists():
        raw=config.read_text(encoding='utf-8-sig')
        try:
            original=json.loads(raw)
        except json.JSONDecodeError:
            print('ERROR: Existing OpenCode configuration has JSONC/comments or invalid JSON; refusing to modify it automatically. Use the printed manual block below.',file=sys.stderr)
            print(json.dumps({'proofframe':{'type':'local','command':[sys.executable,str(source)],'protocol':'legacy'}},indent=2))
            return False
        if not isinstance(original,dict):
            raise ValueError('OpenCode config must be a JSON object')
        backup=config.with_name(config.name+'.backup.'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
        shutil.copy2(config,backup)
        print('Backup:',backup)
    else:
        original={'$schema':'https://opencode.ai/config.json'}
    mcp=original.setdefault('mcp',{})
    if not isinstance(mcp,dict):
        raise ValueError('Unexpected mcp config structure')
    servers=mcp.setdefault('servers',{})
    if not isinstance(servers,dict):
        raise ValueError('Unexpected mcp.servers structure')
    new_entry={'type':'local','command':[sys.executable,str(source)],'cwd':str(source.parent),'protocol':'legacy'}
    if 'proofframe' in servers:
        previous=servers['proofframe']
        if previous==new_entry:
            print('Already configured: ProofFrame points to this installation. No changes required.')
            return True
        commands=previous.get('command',[]) if isinstance(previous,dict) else []
        recognized=any(isinstance(c,str) and c.lower().replace('\\','/').endswith('/proofframe-mcp/server.py') for c in commands)
        if not recognized:
            raise ValueError('Refusing to replace non-ProofFrame MCP entry named proofframe.')
        if not upgrade:
            raise ValueError('Existing ProofFrame server points elsewhere. Rerun with --upgrade to update only this entry safely.')
        print('Upgrading existing ProofFrame MCP entry; all other MCP entries unchanged.')
    servers['proofframe']=new_entry
    temp=config.with_name(config.name+'.tmp')
    temp.write_text(json.dumps(original,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    temp.replace(config)
    print('Installed config:',config)
    print('Python:',sys.executable)
    print('Server:',source)
    print('Other MCPs were kept unchanged.')
    print('Verify: opencode mcp list')
    return True

if __name__=='__main__':
    args=[a for a in sys.argv[1:] if a!='--upgrade']
    if len(args)>1:
        raise SystemExit('Usage: python install.py [--upgrade] [optional_opencode_config_path]')
    ok=install(args[0] if args else None,upgrade='--upgrade' in sys.argv[1:])
    raise SystemExit(0 if ok else 2)
