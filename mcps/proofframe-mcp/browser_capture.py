"""Dependency-free Chrome/Edge CDP screenshot of an ALREADY running browser tab.

Does not launch browsers, navigate pages, activate tabs, or alter focus.
Requires an existing localhost DevTools remote-debugging port and an attached
page target. Uses a small RFC6455 client to avoid another runtime dependency.
"""
from __future__ import annotations
import base64
import hashlib
import json
import os
import socket
import struct
import urllib.request
from urllib.parse import urlsplit
from pathlib import Path

import evidence
import provenance

class CDPError(Exception):
    pass


def _recv_exact(sock, n):
    chunks=[]
    while n>0:
        part=sock.recv(n)
        if not part:
            raise CDPError('WebSocket connection closed unexpectedly')
        chunks.append(part); n-=len(part)
    return b''.join(chunks)


def _ws_frame(sock, text, opcode=1):
    payload=text.encode('utf-8') if isinstance(text,str) else text
    mask=os.urandom(4)
    n=len(payload)
    head=bytes([0x80|opcode])
    if n<126:
        head+=bytes([0x80|n])
    elif n<65536:
        head+=bytes([0x80|126])+struct.pack('!H',n)
    else:
        head+=bytes([0x80|127])+struct.pack('!Q',n)
    enc=bytes(b^mask[i%4] for i,b in enumerate(payload))
    sock.sendall(head+mask+enc)


def _ws_message(sock):
    parts=[]
    while True:
        h=_recv_exact(sock,2)
        fin=bool(h[0]&0x80)
        op=h[0]&0x0f
        length=h[1]&127
        if length==126:
            length=struct.unpack('!H',_recv_exact(sock,2))[0]
        elif length==127:
            length=struct.unpack('!Q',_recv_exact(sock,8))[0]
        if length>50*1024*1024:
            raise CDPError('CDP message too large')
        masked=bool(h[1]&0x80)
        mask=_recv_exact(sock,4) if masked else None
        data=_recv_exact(sock,length)
        if mask:
            data=bytes(b^mask[i%4] for i,b in enumerate(data))
        if op==8:
            raise CDPError('CDP target closed the WebSocket')
        if op==9:
            _ws_frame(sock,data,opcode=10)
            continue
        if op==10:
            continue
        if op not in (0,1,2):
            raise CDPError(f'Unsupported WebSocket opcode {op}')
        parts.append(data)
        if fin:
            return b''.join(parts).decode('utf-8')


def _connect_websocket(websocket_url):
    u=urlsplit(websocket_url)
    if u.scheme!='ws' or u.hostname not in ('localhost','127.0.0.1','::1'):
        raise CDPError('Only localhost ws:// CDP endpoints are allowed')
    port=u.port or 9222
    sock=socket.create_connection(('127.0.0.1',port),timeout=7)
    sock.settimeout(18)
    key=base64.b64encode(os.urandom(16)).decode()
    path=u.path or '/'
    if u.query:
        path+='?'+u.query
    request=(f'GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\nUpgrade: websocket\r\n'
             'Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n'
             f'Sec-WebSocket-Key: {key}\r\nOrigin: http://localhost:{port}\r\n\r\n')
    sock.sendall(request.encode('ascii'))
    data=b''
    while b'\r\n\r\n' not in data:
        piece=sock.recv(4096)
        if not piece:
            raise CDPError('CDP WebSocket upgrade failed')
        data+=piece
        if len(data)>30000:
            raise CDPError('CDP WebSocket headers exceeded maximum')
    header, rest=data.split(b'\r\n\r\n',1)
    # The handshake should not carry frame bytes; if it does, avoid losing them.
    if rest:
        sock.close()
        raise CDPError('Unexpected extra bytes in handshake; connection rejected safely')
    first=header.split(b'\r\n')[0]
    if b' 101 ' not in first:
        sock.close()
        raise CDPError('WebSocket handshake was rejected: '+first.decode('ascii','replace'))
    accept=base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest())
    if b'sec-websocket-accept: '+accept.lower() not in header.lower():
        sock.close()
        raise CDPError('WebSocket acceptance key mismatch')
    return sock


def list_browser_tabs(port=9222):
    port=int(port)
    if not (1 <= port <= 65535):
        raise ValueError('Port outside valid range')
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/json/list',timeout=4) as res:
            payload=res.read(1024*1024)
        data=json.loads(payload)
        if not isinstance(data,list):
            raise CDPError('Unexpected CDP target listing')
        result=[]
        for p in data:
            if p.get('type')=='page':
                target_url=p.get('url','')
                info=urlsplit(target_url)
                safe_url=info._replace(query='[REDACTED]' if info.query else '',fragment='').geturl()
                result.append({'id':p.get('id'),'title':p.get('title',''),'url':safe_url,'ws_available':bool(p.get('webSocketDebuggerUrl'))})
        return {'status':'OK','port':port,'count':len(result),'tabs':result}
    except Exception as e:
        return {'status':'CDP_NOT_AVAILABLE','port':port,'message':f'{type(e).__name__}: {e}. Browser must already expose a localhost CDP debugging port.'}


def capture_browser_tab(port=9222, target_id=None, title_contains='', output_path=None, full_page=False):
    port=int(port)
    if not (1<=port<=65535):
        raise ValueError('Invalid port')
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/json/list',timeout=4) as res:
            pages=json.loads(res.read(1024*1024))
    except Exception as e:
        return {'status':'CDP_NOT_AVAILABLE','message':f'Cannot find live browser debugger: {e}'}
    pages=[p for p in pages if p.get('type')=='page']
    if target_id:
        pages=[p for p in pages if p.get('id')==target_id]
    if title_contains:
        pages=[p for p in pages if title_contains.lower() in p.get('title','').lower()]
    if len(pages)!=1:
        return {'status':'AMBIGUOUS_BROWSER_TARGET','matches':len(pages),'message':'Specify target_id or title_contains to select exactly one pre-existing page.'}
    p=pages[0]
    if not p.get('webSocketDebuggerUrl'):
        return {'status':'CDP_NOT_AVAILABLE','message':'Selected target does not publish its debugger WebSocket URL.'}
    sock=None
    try:
        sock=_connect_websocket(p['webSocketDebuggerUrl'])
        params={'format':'png','fromSurface':True,'captureBeyondViewport':bool(full_page)}
        if full_page:
            # CDP captureBeyondViewport alone is supported by modern Chromium.
            # It does not require changing viewport or foreground tab state.
            pass
        _ws_frame(sock,json.dumps({'id':1001,'method':'Page.captureScreenshot','params':params}))
        for _ in range(90):
            msg=json.loads(_ws_message(sock))
            if msg.get('id')!=1001:
                continue
            if 'error' in msg:
                raise CDPError(str(msg['error']))
            payload=msg.get('result',{}).get('data')
            if not payload:
                raise CDPError('No image data returned by browser')
            raw=base64.b64decode(payload,validate=True)
            if not raw.startswith(b'\x89PNG\r\n\x1a\n'):
                raise CDPError('Browser returned invalid PNG bytes')
            dest=evidence.make_path('browser_cdp',output_path)
            dest.write_bytes(raw)
            verification=evidence.verify_image(str(dest))
            if not verification['valid']:
                dest.unlink(missing_ok=True)
                return {'status':'BLANK_CAPTURE','message':'Captured browser image did not pass validation'}
            ledger=provenance.record(dest, 'native_screenshot', 'chromium_cdp_captureScreenshot', details={
                'target_id':p.get('id'), 'target_title':p.get('title'),
                'full_page':bool(full_page), 'activated_tab_by_tool':False})
            return {'status':'OK','provenance_path':ledger,'poc_primary':True,'source_type':'browser_native_cdp','path':str(dest),'target_id':p.get('id'),'target_title':p.get('title'),'full_page':bool(full_page),'activated_tab':False,'verify':verification}
        return {'status':'CDP_TIMEOUT','message':'Did not get matching captureScreenshot response within message limit.'}
    except Exception as e:
        return {'status':'CDP_CAPTURE_FAILED','message':f'{type(e).__name__}: {e}'}
    finally:
        if sock:
            sock.close()
