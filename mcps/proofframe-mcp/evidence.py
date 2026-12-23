"""ProofFrame evidence rendering, annotation, verification, and packaging.

Only Pillow is required. Original images and raw source files are not modified.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import math
import os
import re
import shutil
import zipfile
from pathlib import Path
from urllib.parse import urlsplit
from PIL import Image, ImageDraw, ImageFilter, ImageFont, ImageStat
import provenance

VERSION = '0.2.0'
ROOT = Path(os.environ.get('PROOFFRAME_OUTPUT', str(Path.home() / 'Pictures' / 'ProofFrame'))).expanduser()
MAX_SOURCE_BYTES = 30 * 1024 * 1024
MAX_PIXELS = 24_000_000
COLORS = {
    'bg': '#10151E', 'panel': '#1A2330', 'muted': '#9BAEC5',
    'text': '#EDF3F9', 'cyan': '#70D9E9', 'yellow': '#F6C75B',
    'green': '#66D2A4', 'red': '#FF737F', 'orange': '#F7A86D',
    'line': '#344358'
}
COLOR_ALIASES = {
    'red': '#FF5252', 'yellow': '#FFD43B', 'blue': '#3BA4FF',
    'green': '#32D583', 'orange': '#FF9B42', 'white': '#FFFFFF',
    'black': '#000000', 'cyan': '#42E8F4', 'purple': '#BA8CFF'
}


def now_utc():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def make_path(prefix: str, output_path: str | None = None, suffix='.png') -> Path:
    ROOT.mkdir(parents=True, exist_ok=True)
    if output_path:
        dest = Path(output_path).expanduser().resolve()
        if dest.suffix.lower() != suffix.lower():
            raise ValueError(f'Output must end in {suffix}')
    else:
        tag = dt.datetime.now().strftime('%Y%m%d_%H%M%S_%f')
        dest = ROOT / f'{prefix}_{tag}{suffix}'
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        raise ValueError(f'Refusing to overwrite existing evidence: {dest}')
    return dest


def save_png(img: Image.Image, dest: Path):
    img.save(dest, format='PNG', optimize=True)
    return str(dest)


def _font(mono=False, size=23, bold=False):
    candidates = []
    if os.name == 'nt':
        if mono:
            candidates += [r'C:\Windows\Fonts\consolab.ttf' if bold else r'C:\Windows\Fonts\consola.ttf']
        else:
            candidates += [r'C:\Windows\Fonts\segoeuib.ttf' if bold else r'C:\Windows\Fonts\segoeui.ttf']
    else:
        root = '/usr/share/fonts/truetype/dejavu/'
        candidates += [root + ('DejaVuSansMono-Bold.ttf' if bold else 'DejaVuSansMono.ttf') if mono else root + ('DejaVuSans-Bold.ttf' if bold else 'DejaVuSans.ttf')]
    for path in candidates:
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            pass
    return ImageFont.load_default()


def _fit(draw, s, font, width):
    s = str(s).replace('\t', '    ').replace('\r', '')
    if draw.textlength(s, font=font) <= width:
        return s
    if width <= draw.textlength('...', font=font):
        return ''
    lo, hi = 0, len(s)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if draw.textlength(s[:mid] + '...', font=font) <= width:
            lo = mid
        else:
            hi = mid - 1
    return s[:lo] + '...'


def _wrap(draw, text, font, max_width):
    lines = []
    for original in str(text).replace('\r', '').split('\n'):
        if not original:
            lines.append('')
            continue
        words = re.findall(r'\S+\s*', original)
        line = ''
        for word in words:
            if draw.textlength(line + word, font=font) <= max_width:
                line += word
            else:
                if line:
                    lines.append(line.rstrip())
                line = ''
                if draw.textlength(word, font=font) > max_width:
                    part = ''
                    for ch in word:
                        if draw.textlength(part + ch, font=font) > max_width and part:
                            lines.append(part)
                            part = ''
                        part += ch
                    line = part
                else:
                    line = word
        lines.append(line.rstrip())
    return lines


SENSITIVE_KEY = re.compile(r'(?:password|passwd|api[_-]?key|secret|authorization|cookie|csrf|access[_-]?token|refresh[_-]?token|private[_-]?key|session[_-]?id)', re.I)
EMAIL = re.compile(r'(?<![\w.+-])([\w.+-])([\w.+-]*)(@[^\s@<>\"]+)', re.I)
JWT = re.compile(r'(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]*')
HDR = re.compile(r'(?im)\b(Authorization|Cookie|Set-Cookie|X-Api-Key|X-Auth-Token):\s*([^\r\n]+)')
ASSIGN = re.compile(r'(?i)\b(access_token|refresh_token|api_key|password|client_secret)\b\s*[:=]\s*[\"\']?([^\s,;\"\'}]+)')
JSON_SECRET = re.compile(r'(?i)(\"(?:access_token|refresh_token|api[_-]?key|password|client_secret|authorization|cookie|set-cookie|private_key|csrf)\"\s*:\s*\")([^\"]*)(\")')
ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')


def safe_text(value, mask_pii=True):
    s = str(value)
    # Bodies commonly contain JSON encoded within a string. Parse and redact
    # structured keys instead of relying only on regexes for HTTP header lines.
    if s.lstrip().startswith(('{','[')) and len(s) < 2_000_000:
        try:
            parsed=json.loads(s)
            if isinstance(parsed,(dict,list)):
                return json.dumps(sanitize_structured(parsed, mask_pii), ensure_ascii=False)
        except (ValueError, TypeError, RecursionError):
            pass
    s = ANSI.sub('', s)
    s = JSON_SECRET.sub(lambda m: m.group(1) + '[REDACTED]' + m.group(3), s)
    s = HDR.sub(lambda m: m.group(1) + ': [REDACTED]', s)
    s = ASSIGN.sub(lambda m: m.group(1) + '=[REDACTED]', s)
    s = JWT.sub('[REDACTED JWT]', s)
    if mask_pii:
        s = EMAIL.sub(lambda m: m.group(1) + '***' + m.group(3), s)
    return s


def sanitize_structured(value, mask_pii=True, depth=0):
    if depth > 15:
        return '[DEPTH LIMIT]'
    if isinstance(value, dict):
        return {str(k): ('[REDACTED]' if SENSITIVE_KEY.search(str(k)) else sanitize_structured(v, mask_pii, depth + 1)) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_structured(x, mask_pii, depth + 1) for x in value[:100]]
    if isinstance(value, str):
        return safe_text(value, mask_pii)
    return value


def read_text_tail(file_path: str, max_bytes=MAX_SOURCE_BYTES):
    p = Path(file_path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(p)
    size = p.stat().st_size
    with p.open('rb') as f:
        truncated = size > max_bytes
        if truncated:
            f.seek(-max_bytes, 2)
        raw = f.read(max_bytes)
    if truncated:
        # Avoid displaying an incomplete first line.
        newline = raw.find(b'\n')
        if newline >= 0:
            raw = raw[newline + 1:]
    if raw.startswith((b'\xff\xfe', b'\xfe\xff')):
        content = raw.decode('utf-16', errors='replace')
    elif raw.startswith(b'\xef\xbb\xbf'):
        content = raw.decode('utf-8-sig', errors='replace')
    else:
        try:
            content = raw.decode('utf-8')
        except UnicodeDecodeError:
            content = raw.decode('cp1252', errors='replace')
    return p, content, size, truncated


def _base_canvas(w, h, heading, meta, badge):
    im = Image.new('RGB', (w, h), COLORS['bg'])
    d = ImageDraw.Draw(im)
    d.rounded_rectangle((28, 24, w - 28, h - 28), radius=20, fill=COLORS['panel'])
    d.rectangle((45, 43, 53, 103), fill=COLORS['cyan'])
    d.text((76, 48), heading, font=_font(size=36, bold=True), fill=COLORS['text'])
    d.text((77, 104), _fit(d, meta, _font(size=18), w - 150), font=_font(size=18), fill=COLORS['muted'])
    d.rounded_rectangle((w - 440, 45, w - 60, 89), radius=12, fill='#283A4C')
    d.text((w - 425, 54), _fit(d, badge, _font(size=16, bold=True), 350), font=_font(size=16, bold=True), fill=COLORS['yellow'])
    d.line((57, 147, w - 58, 147), fill=COLORS['line'], width=2)
    return im, d


def render_terminal_log(file_path: str, output_path=None, title='Terminal evidence', last_lines=35, mask_pii=True):
    p, content, size, tail_truncated = read_text_tail(file_path)
    if last_lines < 1 or last_lines > 75:
        raise ValueError('last_lines must be between 1 and 75')
    content = safe_text(content, mask_pii)
    lines = content.splitlines()[-last_lines:]
    w = 1720
    h = max(480, min(3000, 250 + len(lines) * 36 + 155))
    im, draw = _base_canvas(w, h, title, f'Source: {p.name} | SHA256: {sha256(p)[:20]}... | UTC: {now_utc()}', 'RENDERED FROM SOURCE LOG')
    mono = _font(mono=True, size=20)
    top = 194
    draw.rounded_rectangle((56, 177, w - 56, h - 103), radius=12, fill='#0B1016')
    visible = 0
    maxrows = (h - 315) // 31
    clipped = 0
    for line in lines:
        if visible >= maxrows:
            clipped += 1
            continue
        c = COLORS['text']
        if re.search(r'\b(?:403|401|500|502|503)\b', line):
            c = COLORS['red']
        elif re.search(r'\b(?:200|201|204)\b', line):
            c = COLORS['green']
        display = _fit(draw, line, mono, w - 164)
        draw.text((79, top + visible * 31), display, font=mono, fill=c)
        visible += 1
    notice = 'Output is an evidence rendering, NOT a capture of a terminal window. Original source retained.'
    draw.text((76, h - 83), notice, font=_font(size=17), fill=COLORS['yellow'])
    dest = make_path('terminal', output_path)
    save_png(im, dest)
    ledger = provenance.record(dest, 'rendered_terminal_log', 'offline_text_visualization',
        details={'source':str(p),'source_sha256':sha256(p),'poc_primary':False})
    return {'status': 'OK', 'provenance_path':ledger, 'poc_primary':False, 'source_type': 'rendered_terminal_log', 'path': str(dest), 'source': str(p), 'source_sha256': sha256(p), 'source_bytes': size, 'displayed_lines': visible, 'tail_truncated': tail_truncated, 'lines_omitted_by_canvas': clipped, 'label': 'RENDERED FROM SOURCE LOG', 'verify': verify_image(str(dest))}


def _pick(obj, *keys):
    if not isinstance(obj, dict):
        return None
    for key in keys:
        val = obj.get(key)
        if val is not None:
            return val
    return None


def normalize_flow(obj):
    req = _pick(obj, 'request', 'req') or {}
    resp = _pick(obj, 'response', 'resp') or {}
    if not isinstance(req, dict):
        req = {}
    if not isinstance(resp, dict):
        resp = {}
    url = _pick(req, 'pretty_url', 'url', 'full_url') or _pick(obj, 'url', 'full_url') or ''
    parsed = urlsplit(str(url))
    host = _pick(req, 'host', 'hostname') or _pick(obj, 'host', 'hostname') or parsed.hostname or ''
    path = _pick(req, 'path', 'url_path') or _pick(obj, 'path', 'url_path') or (parsed.path + (('?' + parsed.query) if parsed.query else '')) or '/'
    method = _pick(req, 'method') or _pick(obj, 'method') or '?'
    status = _pick(resp, 'status_code', 'status', 'code') or _pick(obj, 'status_code', 'status', 'code') or '?'
    when = _pick(req, 'timestamp_start', 'time', 'timestamp') or _pick(obj, 'timestamp', 'time') or ''
    if isinstance(when, (float, int)):
        try:
            when = dt.datetime.fromtimestamp(when, tz=dt.timezone.utc).strftime('%H:%M:%S')
        except (OverflowError, OSError, ValueError):
            when = str(when)
    return {'time': str(when), 'method': str(method), 'status': str(status), 'host': str(host), 'path': str(path), 'request': req, 'response': resp, 'raw': obj}


def render_proxy_flows(file_path: str, output_path=None, host_filter='', path_filter='', status_filter='', max_rows=22, focus_index=None, mask_pii=True):
    p, content, size, truncated = read_text_tail(file_path)
    if max_rows < 1 or max_rows > 45:
        raise ValueError('max_rows must be between 1 and 45')
    flows, invalid = [], 0
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                f = normalize_flow(obj)
                if host_filter.lower() not in f['host'].lower():
                    continue
                if path_filter.lower() not in f['path'].lower():
                    continue
                if status_filter and status_filter != f['status']:
                    continue
                flows.append(f)
        except (json.JSONDecodeError, ValueError):
            invalid += 1
    shown = flows[-max_rows:]
    w = 1900
    h = max(625, 315 + len(shown) * 49 + (380 if focus_index is not None else 100))
    h = min(h, 3500)
    im, d = _base_canvas(w, h, 'MITMPROXY | HTTP FLOW EVIDENCE', f'Source: {p.name} | SHA256: {sha256(p)[:20]}... | UTC: {now_utc()}', 'RENDERED FROM JSONL FLOWS')
    d.text((77, 169), f'Matched flows: {len(flows)} | Displayed: {len(shown)} | Skipped invalid JSONL lines: {invalid}' + (' | source tail truncated' if truncated else ''), font=_font(size=21), fill=COLORS['muted'])
    x = [69, 215, 330, 450, 850, 1823]
    headings = ['TIME', 'METHOD', 'STATUS', 'HOST', 'PATH']
    widths = [138, 107, 112, 392, 962]
    fnt = _font(mono=True, size=22)
    y = 221
    d.rounded_rectangle((60, y - 9, w - 61, y + 42), radius=8, fill='#283749')
    for i, heading in enumerate(headings):
        d.text((x[i] + 8, y + 1), heading, font=_font(size=21, bold=True), fill=COLORS['cyan'])
    y += 55
    for i, flow in enumerate(shown):
        if i % 2 == 0:
            d.rectangle((61, y - 4, w - 61, y + 43), fill='#202C3B')
        cells = [flow['time'], flow['method'], flow['status'], flow['host'], flow['path']]
        for j, val in enumerate(cells):
            safe = safe_text(val, mask_pii)
            c = COLORS['text']
            if j == 2:
                c = COLORS['green'] if safe.startswith('2') else (COLORS['red'] if safe.startswith(('4', '5')) else COLORS['yellow'])
            d.text((x[j] + 8, y + 5), _fit(d, safe, fnt, widths[j] - 16), font=fnt, fill=c)
        y += 49
    if focus_index is not None:
        index = int(focus_index)
        if not (-len(flows) <= index < len(flows)):
            raise ValueError(f'focus_index must target a matched flow from 0 to {len(flows) - 1} or use -1 for most recent')
        focus = flows[index]
        y += 23
        d.line((78, y, w - 77, y), fill=COLORS['line'], width=2)
        y += 15
        d.text((78, y), 'SELECTED FLOW: AUTHENTIC SOURCE FIELDS (REDACTED)', font=_font(size=22, bold=True), fill=COLORS['yellow'])
        y += 44
        detail = {'request': focus['request'], 'response': focus['response']}
        rendered = json.dumps(sanitize_structured(detail, mask_pii), indent=2, ensure_ascii=False)
        # Mask the entire representation too, for unstructured embedded header strings.
        wrapped = []
        for line in safe_text(rendered, mask_pii).splitlines():
            wrapped.extend(_wrap(d, line, _font(mono=True, size=16), w - 185))
        for line in wrapped[:12]:
            if y > h - 85:
                break
            d.text((82, y), _fit(d, line, _font(mono=True, size=16), w - 185), font=_font(mono=True, size=16), fill=COLORS['text'])
            y += 22
    d.text((78, h - 67), 'Evidence rendering from captured HTTP flows. NOT an application-window screenshot.', font=_font(size=19), fill=COLORS['yellow'])
    dest = make_path('mitmproxy_flows', output_path)
    save_png(im, dest)
    ledger = provenance.record(dest, 'rendered_mitmproxy_flows', 'offline_jsonl_visualization',
        details={'source':str(p),'source_sha256':sha256(p),'poc_primary':False})
    return {'status':'OK', 'provenance_path':ledger, 'poc_primary':False, 'source_type':'rendered_mitmproxy_flows', 'path': str(dest), 'source':str(p), 'source_sha256':sha256(p), 'source_bytes': size, 'matches': len(flows), 'displayed_rows':len(shown), 'invalid_lines':invalid, 'source_tail_truncated':truncated, 'label':'RENDERED FROM JSONL FLOWS', 'verify':verify_image(str(dest))}


def _c(val):
    if not isinstance(val, str):
        raise ValueError('color must be a string')
    val = COLOR_ALIASES.get(val.lower(), val)
    if not re.fullmatch(r'#[0-9a-fA-F]{6}', val):
        raise ValueError('Color must be a named color or #RRGGBB')
    return val


def _bbox(item, w, h):
    x = int(item.get('x', 0)); y = int(item.get('y', 0))
    ww = int(item.get('width', 0)); hh = int(item.get('height', 0))
    if ww < 1 or hh < 1 or x < 0 or y < 0 or x + ww > w or y + hh > h:
        raise ValueError(f'Invalid rectangle ({x},{y},{ww},{hh}) for {w}x{h}')
    return x, y, x + ww, y + hh


def annotate_image(image_path, annotations, output_path=None):
    source = Path(image_path).expanduser().resolve()
    if not source.is_file():
        raise FileNotFoundError(source)
    if not isinstance(annotations, list) or not annotations or len(annotations) > 80:
        raise ValueError('annotations must contain 1 to 80 entries')
    with Image.open(source) as initial:
        if initial.width * initial.height > MAX_PIXELS:
            raise ValueError('Image too large')
        im = initial.convert('RGB')
    w,h = im.size
    d = ImageDraw.Draw(im)
    redactions=[]
    for a in annotations:
        if not isinstance(a, dict):
            raise ValueError('annotations must be objects')
        kind = str(a.get('kind','')).lower()
        if kind in ('blur','redact'):
            redactions.append(a)
            continue
        color = _c(a.get('color','red'))
        stroke = max(1, min(25, int(a.get('stroke', 6))))
        if kind in ('rectangle','highlight','ellipse'):
            b = _bbox(a,w,h)
            if kind == 'rectangle':
                d.rectangle(b, outline=color, width=stroke)
            elif kind == 'ellipse':
                d.ellipse(b, outline=color, width=stroke)
            else:
                layer = Image.new('RGBA', im.size, (0,0,0,0))
                dl = ImageDraw.Draw(layer)
                rgb = tuple(bytes.fromhex(color.lstrip('#')))
                dl.rectangle(b, fill=(*rgb, max(25, min(130,int(a.get('opacity',68))))))
                im = Image.alpha_composite(im.convert('RGBA'),layer).convert('RGB')
                d = ImageDraw.Draw(im)
        elif kind == 'arrow':
            pts = (int(a.get('x1',-1)),int(a.get('y1',-1)),int(a.get('x2',-1)),int(a.get('y2',-1)))
            if not all(0 <= n < lim for n,lim in zip(pts,(w,h,w,h))):
                raise ValueError('Arrow endpoints must be within image')
            x1,y1,x2,y2=pts
            d.line(((x1,y1),(x2,y2)), fill=color, width=stroke)
            angle=math.atan2(y2-y1,x2-x1)
            L = max(16, stroke * 4)
            side = math.pi/6
            d.polygon([(x2,y2),(x2-L*math.cos(angle-side),y2-L*math.sin(angle-side)),(x2-L*math.cos(angle+side),y2-L*math.sin(angle+side))], fill=color)
        elif kind in ('text','callout'):
            x=int(a.get('x',-1)); y=int(a.get('y',-1))
            if not 0 <= x < w or not 0 <= y < h:
                raise ValueError('Text position outside image')
            size=max(12,min(80,int(a.get('size',27))))
            font=_font(size=size,bold=True)
            if kind=='callout':
                number=str(a.get('number','1'))[:3]
                radius=max(15,size)
                d.ellipse((x-radius,y-radius,x+radius,y+radius), fill=color, outline='#121721', width=3)
                bb=d.textbbox((0,0),number,font=font)
                d.text((x-(bb[2]-bb[0])/2,y-(bb[3]-bb[1])/2-bb[1]),number,font=font,fill='#111111')
                note=str(a.get('text',''))[:250]
                if note:
                    maxw=max(100,w-x-radius-16)
                    note_font=_font(size=max(14,size-6),bold=True)
                    for idx,line in enumerate(_wrap(d,note,note_font,maxw)[:3]):
                        tx=x+radius+10; ty=y-14+idx*(size+4)
                        d.text((tx,ty),line,font=note_font,fill=color,stroke_width=2,stroke_fill='#10151E')
            else:
                for idx,line in enumerate(str(a.get('text',''))[:400].splitlines()[:6]):
                    d.text((x,y+idx*(size+4)),_fit(d,line,font,w-x-8),font=font,fill=color,stroke_width=2,stroke_fill='#10151E')
        else:
            raise ValueError(f'Unknown annotation kind: {kind}')
    # Guaranteed redactions LAST, so arrows/text do not expose redacted data.
    for a in redactions:
        kind=a.get('kind','').lower()
        l,t,r,b=_bbox(a,w,h)
        if kind == 'redact':
            d.rectangle((l,t,r,b),fill=_c(a.get('color','black')))
        else:
            tile=im.crop((l,t,r,b)).filter(ImageFilter.GaussianBlur(radius=max(8,min(80,int(a.get('radius',22))))))
            im.paste(tile,(l,t))
    dest=make_path('annotated',output_path)
    save_png(im,dest)
    ledger = provenance.record(dest, 'annotated_image', 'pixel_annotation_on_unchanged_copy', parents=[source])
    return {'status':'OK','provenance_path':ledger, 'provenance':provenance.inspect(dest), 'source_type':'annotated_copy','path':str(dest),'source':str(source),'source_sha256':sha256(source),'annotation_count':len(annotations),'verify':verify_image(str(dest))}


def verify_image(image_path, compare_to=None):
    p=Path(image_path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(p)
    with Image.open(p) as tmp:
        im=tmp.convert('RGB')
    w,h=im.size
    sample=im.copy(); sample.thumbnail((256,256))
    colors=sample.getcolors(maxcolors=10)
    unique = len(colors) if colors is not None else '>10'
    ranges=tuple(round(e,1) for e in ImageStat.Stat(sample).extrema[0])
    flat=(isinstance(unique,int) and unique <= 1)
    result={'path':str(p),'width':w,'height':h,'bytes':p.stat().st_size,'sha256':sha256(p),'is_flat_color':flat,'sample_unique_colors':unique,'readable_png':p.suffix.lower()=='.png','warnings':[]}
    if flat:
        result['warnings'].append('Image is one flat color; likely a failed PrintWindow capture.')
    if w < 350 or h < 150:
        result['warnings'].append('Image dimensions are unusually small.')
    if compare_to:
        other=Path(compare_to).expanduser().resolve()
        result['identical_to_compare']=(sha256(other)==sha256(p))
        if result['identical_to_compare']:
            result['warnings'].append('Byte-identical to comparison image; could be stale if a new frame was expected.')
    result['valid']=not flat and w>=350 and h>=150
    return result


def compare_evidence(left_path, right_path, output_path=None, title='Evidence comparison', left_label='Expected restriction', right_label='Observed API result'):
    paths=[Path(x).expanduser().resolve() for x in (left_path,right_path)]
    for p in paths:
        if not p.is_file():
            raise FileNotFoundError(p)
    w,h=1900,1050
    canvas, d=_base_canvas(w,h,title,'Source images shown without cropping; scaled to fit their panels. UTC: '+now_utc(),'SIDE-BY-SIDE EVIDENCE')
    display=[]
    for index, (p,label) in enumerate(zip(paths,(left_label,right_label))):
        x0=57+index*907
        x1=x0+889
        d.rounded_rectangle((x0,177,x1,960),radius=12,fill='#0B111B')
        d.text((x0+16,192),_fit(d,label,_font(size=23,bold=True),845),font=_font(size=23,bold=True),fill=COLORS['cyan'] if index==0 else COLORS['yellow'])
        with Image.open(p) as input_image:
            im=input_image.convert('RGB')
        im.thumbnail((851,690))
        ox=x0+(889-im.width)//2
        oy=260+(690-im.height)//2
        canvas.paste(im,(ox,oy))
        d.rectangle((ox-1,oy-1,ox+im.width,oy+im.height),outline=COLORS['line'],width=2)
        display.append({'source':str(p),'sha256':sha256(p),'displayed_size':im.size})
    d.text((75,h-64),'Composite evidence; source files preserved and individually hashed.',font=_font(size=19),fill=COLORS['muted'])
    dest=make_path('comparison',output_path)
    save_png(canvas,dest)
    ledger = provenance.record(dest, 'comparison_composite', 'side_by_side_composite', parents=paths)
    return {'status':'OK','provenance_path':ledger, 'provenance':provenance.inspect(dest), 'source_type':'comparison_composite','path':str(dest),'sources':display,'verify':verify_image(str(dest))}


def package_evidence(files, output_path=None, note='', include_raw=False, purpose='poc', allow_imported_external=False):
    """PoC mode is strictly source-first; visuals rendered from logs cannot be added."""
    if purpose not in ('poc', 'reference'):
        raise ValueError('purpose must be poc or reference')
    if not isinstance(files,list) or not files or len(files)>75:
        raise ValueError('files must contain 1 to 75 file paths')
    checked=[]
    seen=set()
    for path in files:
        p=Path(path).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(p)
        if str(p) in seen:
            raise ValueError('Duplicate artifact path: '+str(p))
        seen.add(str(p))
        if p.stat().st_size>100*1024*1024:
            raise ValueError('Individual evidence file exceeds 100 MiB limit')
        if p.suffix.lower() not in ('.png','.jpg','.jpeg','.txt','.json','.jsonl','.har','.http','.flow','.log'):
            raise ValueError(f'Disallowed file type: {p.suffix}')
        if p.suffix.lower() in ('.json','.jsonl','.har','.txt','.http','.flow','.log') and not include_raw:
            raise ValueError('Raw original sources require include_raw=true; may contain secrets or PII.')
        info=provenance.inspect(p)
        if purpose=='poc':
            if not info['integrity_ok']:
                raise ValueError('POC_REJECTED_UNVERIFIED: '+p.name+' has missing/invalid provenance: '+ '; '.join(info['warnings']))
            if not info['poc_eligible']:
                if not (allow_imported_external and info['eligible_with_external_opt_in']):
                    raise ValueError('POC_REJECTED_NONORIGINAL: '+p.name+' is '+info['kind']+'. Rendered images cannot be primary or supporting PoC screenshot evidence; use purpose=reference for illustrations.')
        checked.append((p,info))
    if purpose=='poc':
        included={str(p) for p,_ in checked}
        for _,info in checked:
            if info['kind'] in ('annotated_image','comparison_composite'):
                for parent in info.get('parents',[]):
                    if parent['path'] not in included:
                        raise ValueError('POC_MISSING_PARENT_ARTIFACT: annotated/composite image requires its unmodified source inside the same PoC package: '+parent['path'])
    if purpose=='poc' and not any(info['primary_original'] or (allow_imported_external and info['kind']=='imported_external_screenshot') for _,info in checked):
        raise ValueError('POC_REQUIRES_ORIGINAL: Include at least one original native capture, byte-exact raw source/record, or explicitly accepted external screenshot. Annotations alone are insufficient.')
    dest=make_path('poc_evidence' if purpose=='poc' else 'reference_images',output_path,suffix='.zip')
    manifest={'version':VERSION,'created_utc':now_utc(),'purpose':purpose,'note':str(note)[:500], 'files':[],
        'integrity_model':'SHA256 inventory with editable local metadata; NOT a signed forensic attestation',
        'warning':'Original raw HTTP flows and screenshots may contain secrets or PII; inspect before sharing.'}
    try:
        with zipfile.ZipFile(dest,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
            for index,(p,info) in enumerate(checked,1):
                arc=f'files/{index:02d}_{p.name}'
                z.write(p,arc)
                item={'entry':arc,'sha256':sha256(p),'bytes':p.stat().st_size,
                      'type':p.suffix.lower(), 'provenance_kind':info['kind'], 'capture_method':info.get('method'),
                      'integrity_ok':info['integrity_ok'], 'primary_original':info['primary_original'],
                      'poc_eligible':info['poc_eligible'], 'accepted_under_external_opt_in':bool(allow_imported_external and not info['poc_eligible'] and info['eligible_with_external_opt_in']), 'warnings':info['warnings']}
                if info['tracked']:
                    sp=provenance.sidecar_path(p)
                    sidearc=f'provenance/{index:02d}_{sp.name}'
                    z.write(sp,sidearc)
                    item['sidecar_entry']=sidearc
                    item['sidecar_sha256']=sha256(sp)
                manifest['files'].append(item)
            z.writestr('manifest.json',json.dumps(manifest,indent=2,ensure_ascii=False))
    except Exception:
        dest.unlink(missing_ok=True)
        raise
    return {'status':'OK','path':str(dest),'sha256':sha256(dest),'files_count':len(checked),'purpose':purpose,'include_raw':include_raw,'manifest':manifest}


def capture_poc(target_type, *, hwnd=None, port=9222, target_id=None, title_contains='',
                file_path=None, output_path=None, host_filter='', path_filter='', status_filter='',
                focus_index=-1, application='external application', annotations=None):
    """PoC-FIRST: never silently substitute an illustration for original evidence."""
    if target_type == 'window':
        if hwnd is None:
            raise ValueError('hwnd required for window PoC')
        import win_capture
        result=win_capture.capture_window(hwnd,output_path)
    elif target_type == 'browser':
        import browser_capture
        result=browser_capture.capture_browser_tab(port,target_id,title_contains,output_path)
    elif target_type == 'mitmproxy_record':
        if not file_path:
            raise ValueError('file_path required for mitmproxy_record')
        result=extract_original_flow_record(file_path,output_path,host_filter,path_filter,status_filter,focus_index)
    elif target_type == 'raw_source':
        if not file_path:
            raise ValueError('file_path required for raw_source')
        result=snapshot_original_source(file_path,output_path)
    elif target_type == 'external_screenshot':
        if not file_path:
            raise ValueError('file_path required for external_screenshot')
        result=import_external_screenshot(file_path,output_path,application)
    else:
        raise ValueError('target_type must be window, browser, mitmproxy_record, raw_source or external_screenshot')
    if result.get('status')!='OK':
        result['poc_policy']='CAPTURE_FAILED_NO_GENERATED_FALLBACK'
        result['message']=result.get('message','Original target unavailable. No simulated screenshot will be generated.')
        return result
    result['poc_policy']='ORIGINAL_ONLY'
    result['provenance']=provenance.inspect(result['path'])
    if annotations:
        if Path(result['path']).suffix.lower()!='.png':
            return {**result,'annotation_status':'SKIPPED_NOT_AN_IMAGE',
                    'annotation_message':'Raw HTTP evidence remains original bytes, not a visual screenshot.'}
        result['annotation']=annotate_image(result['path'],annotations)
    return result


def snapshot_original_source(file_path, output_path=None):
    """Make a byte-for-byte retained copy of real HTTP/terminal evidence, no rendering."""
    source=Path(file_path).expanduser().resolve()
    if not source.is_file():
        raise FileNotFoundError(source)
    if source.suffix.lower() not in ('.jsonl','.json','.har','.txt','.http','.flow','.log'):
        raise ValueError('Only source data files (.jsonl/.json/.har/.txt/.http/.flow/.log) are accepted')
    if source.stat().st_size>100*1024*1024:
        raise ValueError('Source exceeds 100 MiB')
    if output_path:
        dest=make_path('raw_source',output_path,suffix=source.suffix)
    else:
        dest=make_path('raw_source',suffix=source.suffix)
    try:
        shutil.copyfile(source,dest)
        original_hash=sha256(source)
        copy_hash=sha256(dest)
        if original_hash!=copy_hash:
            raise ValueError('Source mutated while being copied; retry with a static/rotated file')
        ledger=provenance.record(dest,'verbatim_raw_source','byte_exact_file_copy',details={
            'source_path':str(source), 'source_sha256_at_copy':original_hash, 'source_bytes':source.stat().st_size})
        return {'status':'OK','source_type':'verbatim_raw_source','path':str(dest),
                'sha256':copy_hash,'source_sha256':original_hash,'byte_exact':True,
                'poc_primary':True,'provenance_path':ledger,'privacy_warning':'Contains unredacted original data; inspect before sharing.'}
    except Exception:
        dest.unlink(missing_ok=True)
        raise


def extract_original_flow_record(file_path, output_path=None, host_filter='', path_filter='', status_filter='', focus_index=-1):
    """Export a verbatim original JSONL row; no reserialization, redaction, or fabricated fields."""
    source=Path(file_path).expanduser().resolve()
    if not source.is_file():
        raise FileNotFoundError(source)
    if source.stat().st_size>100*1024*1024:
        raise ValueError('Source exceeds 100 MiB')
    found=[]
    with source.open('rb') as f:
        while True:
            at=f.tell()
            line=f.readline()
            if not line:
                break
            try:
                obj=json.loads(line.decode('utf-8-sig'))
                if not isinstance(obj,dict):
                    continue
                parsed=normalize_flow(obj)
                if host_filter.lower() not in parsed['host'].lower() or path_filter.lower() not in parsed['path'].lower():
                    continue
                if status_filter and str(status_filter)!=parsed['status']:
                    continue
                found.append((at,line,parsed))
            except (UnicodeError,json.JSONDecodeError,ValueError):
                continue
    if not found:
        return {'status':'NO_MATCHING_RAW_FLOW','message':'No matching original flow record. No image or evidence has been generated.'}
    if not -len(found)<=int(focus_index)<len(found):
        raise ValueError('focus_index outside matching original flow records')
    offset,line,parsed=found[int(focus_index)]
    dest=make_path('original_flow',output_path,suffix='.jsonl')
    try:
        dest.write_bytes(line)
        if dest.read_bytes()!=line:
            raise RuntimeError('Byte-exact flow record verification failed')
        ledger=provenance.record(dest,'verbatim_raw_record','byte_exact_jsonl_record',details={
            'source_path':str(source),'source_sha256_at_export':sha256(source),'source_offset_bytes':offset,
            'record_sha256':sha256(dest),'matching_records':len(found)})
        return {'status':'OK','source_type':'verbatim_raw_record','path':str(dest), 'source':str(source),
                'source_sha256':sha256(source),'record_sha256':sha256(dest),'record_bytes':len(line),
                'matching_records':len(found),'record_index':int(focus_index),'byte_exact':True,
                'request_method':parsed['method'], 'request_host':parsed['host'],
                'request_path':safe_text(parsed['path']), 'response_status':parsed['status'],
                'poc_primary':True,'provenance_path':ledger,
                'privacy_warning':'Export includes original unredacted flow JSONL. Review before sharing.'}
    except Exception:
        dest.unlink(missing_ok=True)
        raise


def import_external_screenshot(file_path, output_path=None, application='external application'):
    """Copy an existing screenshot as-is. No assertion that tool observed its capture."""
    source=Path(file_path).expanduser().resolve()
    if not source.is_file():
        raise FileNotFoundError(source)
    if source.suffix.lower()!='.png':
        raise ValueError('Import only PNG screenshots for lossless byte preservation')
    verify=verify_image(source)
    if not verify['valid']:
        raise ValueError('Imported screenshot is blank or invalid')
    dest=make_path('imported_original',output_path)
    try:
        shutil.copyfile(source,dest)
        if sha256(dest)!=sha256(source):
            raise ValueError('Source changed during screenshot import')
        ledger=provenance.record(dest,'imported_external_screenshot','lossless_byte_copy_external',details={
            'original_path':str(source), 'source_sha256_at_import':sha256(source),
            'application_claimed':str(application)[:100], 'capture_origin_verified_by_tool':False})
        return {'status':'OK','source_type':'imported_external_screenshot', 'path':str(dest),
                'sha256':sha256(dest),'byte_exact':True,'poc_primary':False,
                'requires_external_opt_in':True,'provenance_path':ledger,
                'warning':'This file appears to be a screenshot, but ProofFrame did not observe its creation. PoC packaging requires allow_imported_external=true.'}
    except Exception:
        dest.unlink(missing_ok=True)
        raise


def verify_evidence_package(file_path):
    """Verify hashes/declared classification of a ZIP without extracting or trusting a UI."""
    p=Path(file_path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(p)
    if p.stat().st_size>600*1024*1024:
        raise ValueError('Archive too large')
    issues=[]
    with zipfile.ZipFile(p,'r') as z:
        names=z.namelist()
        if 'manifest.json' not in names or len(names)>250:
            raise ValueError('Archive has no manifest or exceeds entry count limit')
        if sum(i.file_size for i in z.infolist())>700*1024*1024:
            raise ValueError('Archive uncompressed size too large')
        manifest=json.loads(z.read('manifest.json'))
        entries=manifest.get('files',[])
        if not isinstance(entries,list) or len(entries)>75:
            raise ValueError('Invalid manifest entry list')
        hashes=set()
        seen=set()
        primary=False
        for entry in entries:
            name=entry.get('entry')
            if not isinstance(name,str) or name not in names or name in seen:
                issues.append('Missing or duplicate manifest item: '+str(name))
                continue
            seen.add(name)
            digest=hashlib.sha256(z.read(name)).hexdigest()
            if digest!=entry.get('sha256'):
                issues.append('SHA256 mismatch: '+name)
            if entry.get('primary_original'):
                primary=True
            hashes.add(digest)
            sidecar=entry.get('sidecar_entry')
            if sidecar:
                if sidecar not in names:
                    issues.append('Missing sidecar: '+sidecar)
                    continue
                raw=z.read(sidecar)
                if hashlib.sha256(raw).hexdigest()!=entry.get('sidecar_sha256'):
                    issues.append('Sidecar SHA256 mismatch: '+sidecar)
                try:
                    data=json.loads(raw)
                    if data.get('schema')!=provenance.SCHEMA or data['artifact']['sha256']!=digest:
                        issues.append('Sidecar does not match item: '+name)
                    for parent in data.get('parents',[]):
                        # check at end after all file sha hashes collected
                        if parent.get('sha256'):
                            pass
                except (ValueError,KeyError,TypeError):
                    issues.append('Invalid sidecar payload: '+sidecar)
        if manifest.get('purpose')=='poc':
            if not primary:
                issues.append('PoC archive lacks any stated primary original')
            for entry in entries:
                kind=entry.get('provenance_kind')
                if kind in provenance.GENERATED_KINDS or kind=='untracked':
                    issues.append('Nonoriginal rendering/untracked file in PoC: '+str(entry.get('entry')))
                sidecar=entry.get('sidecar_entry')
                if sidecar and sidecar in names:
                    try:
                        data=json.loads(z.read(sidecar))
                        for par in data.get('parents',[]):
                            if par.get('sha256') not in hashes:
                                issues.append('Missing original parent for '+str(entry.get('entry')))
                    except (ValueError,TypeError):
                        pass
    return {'status':'OK' if not issues else 'PACKAGE_VERIFICATION_FAILED',
            'path':str(p), 'archive_sha256':sha256(p), 'purpose':manifest.get('purpose'),
            'file_count':len(entries), 'verified':not issues, 'issues':issues,
            'note':'Hash integrity is not a signed attestation of capture authenticity.'}
