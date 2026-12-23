"""Win32 per-window screenshot backend. No focus, restore, show, or launch actions.

PrintWindow is not reliable for hidden/minimized/DirectX windows. Results are
validated, and failures are returned rather than passing off desktop crops.
The potentially hanging PrintWindow API runs in a killable child process.
"""
from __future__ import annotations
import ctypes
import os
import subprocess
import sys
from ctypes import wintypes
from pathlib import Path


def _windows_only():
    if os.name != 'nt':
        raise RuntimeError('WINDOWS_ONLY: Win32 window capture requires Windows 10 or 11')


def _init():
    _windows_only()
    user32 = ctypes.WinDLL('user32', use_last_error=True)
    gdi32 = ctypes.WinDLL('gdi32', use_last_error=True)
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    # Per-monitor V2 DPI awareness. Safe if another module set DPI before us.
    try:
        user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        user32.SetProcessDpiAwarenessContext.restype = wintypes.BOOL
        user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except Exception:
        try:
            user32.SetProcessDPIAware()
        except Exception:
            pass
    return user32,gdi32,kernel32


class RECT(ctypes.Structure):
    _fields_=[('left',wintypes.LONG),('top',wintypes.LONG),('right',wintypes.LONG),('bottom',wintypes.LONG)]


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_=[('biSize',wintypes.DWORD),('biWidth',wintypes.LONG),('biHeight',wintypes.LONG),('biPlanes',wintypes.WORD),('biBitCount',wintypes.WORD),('biCompression',wintypes.DWORD),('biSizeImage',wintypes.DWORD),('biXPelsPerMeter',wintypes.LONG),('biYPelsPerMeter',wintypes.LONG),('biClrUsed',wintypes.DWORD),('biClrImportant',wintypes.DWORD)]


class BITMAPINFO(ctypes.Structure):
    _fields_=[('bmiHeader',BITMAPINFOHEADER),('bmiColors',wintypes.DWORD * 3)]


def list_windows(include_hidden=False, include_untitled=False):
    user32,_,kernel32 = _init()
    user32.EnumWindows.argtypes=[ctypes.WINFUNCTYPE(wintypes.BOOL,wintypes.HWND,wintypes.LPARAM),wintypes.LPARAM]
    user32.EnumWindows.restype=wintypes.BOOL
    user32.GetWindowTextLengthW.argtypes=[wintypes.HWND]
    user32.GetWindowTextLengthW.restype=ctypes.c_int
    user32.GetWindowTextW.argtypes=[wintypes.HWND,wintypes.LPWSTR,ctypes.c_int]
    user32.GetWindowTextW.restype=ctypes.c_int
    user32.GetClassNameW.argtypes=[wintypes.HWND,wintypes.LPWSTR,ctypes.c_int]
    user32.GetClassNameW.restype=ctypes.c_int
    user32.GetWindowThreadProcessId.argtypes=[wintypes.HWND,ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype=wintypes.DWORD
    user32.IsWindowVisible.argtypes=[wintypes.HWND]
    user32.IsWindowVisible.restype=wintypes.BOOL
    user32.IsIconic.argtypes=[wintypes.HWND]
    user32.IsIconic.restype=wintypes.BOOL
    user32.GetWindowRect.argtypes=[wintypes.HWND,ctypes.POINTER(RECT)]
    user32.GetWindowRect.restype=wintypes.BOOL
    items=[]
    callback_t=ctypes.WINFUNCTYPE(wintypes.BOOL,wintypes.HWND,wintypes.LPARAM)
    def cb(hwnd,lparam):
        visible=bool(user32.IsWindowVisible(hwnd))
        if not visible and not include_hidden:
            return True
        length=user32.GetWindowTextLengthW(hwnd)
        if length <= 0 and not include_untitled:
            return True
        titlebuf=ctypes.create_unicode_buffer(length+1)
        user32.GetWindowTextW(hwnd,titlebuf,len(titlebuf))
        clsbuf=ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(hwnd,clsbuf,255)
        pid=wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd,ctypes.byref(pid))
        rect=RECT()
        user32.GetWindowRect(hwnd,ctypes.byref(rect))
        items.append({'hwnd':int(hwnd),'title':titlebuf.value,'class_name':clsbuf.value,'pid':pid.value,'visible':visible,'minimized':bool(user32.IsIconic(hwnd)),'rect':{'x':rect.left,'y':rect.top,'width':rect.right-rect.left,'height':rect.bottom-rect.top}})
        return True
    keep=callback_t(cb)
    user32.EnumWindows(keep,0)
    return items


def _print_window_in_worker(hwnd:int, output_path:str):
    from PIL import Image
    user32,gdi32,_=_init()
    user32.IsWindow.argtypes=[wintypes.HWND]
    user32.IsWindow.restype=wintypes.BOOL
    user32.GetWindowRect.argtypes=[wintypes.HWND,ctypes.POINTER(RECT)]
    user32.GetWindowRect.restype=wintypes.BOOL
    user32.GetWindowDC.argtypes=[wintypes.HWND]
    user32.GetWindowDC.restype=wintypes.HDC
    user32.ReleaseDC.argtypes=[wintypes.HWND,wintypes.HDC]
    user32.ReleaseDC.restype=ctypes.c_int
    user32.PrintWindow.argtypes=[wintypes.HWND,wintypes.HDC,wintypes.UINT]
    user32.PrintWindow.restype=wintypes.BOOL
    gdi32.CreateCompatibleDC.argtypes=[wintypes.HDC]
    gdi32.CreateCompatibleDC.restype=wintypes.HDC
    gdi32.CreateDIBSection.argtypes=[wintypes.HDC,ctypes.POINTER(BITMAPINFO),wintypes.UINT,ctypes.POINTER(ctypes.c_void_p),wintypes.HANDLE,wintypes.DWORD]
    gdi32.CreateDIBSection.restype=wintypes.HBITMAP
    gdi32.SelectObject.argtypes=[wintypes.HDC,wintypes.HANDLE]
    gdi32.SelectObject.restype=wintypes.HANDLE
    gdi32.DeleteObject.argtypes=[wintypes.HANDLE]
    gdi32.DeleteObject.restype=wintypes.BOOL
    gdi32.DeleteDC.argtypes=[wintypes.HDC]
    gdi32.DeleteDC.restype=wintypes.BOOL
    wh=wintypes.HWND(hwnd)
    if not user32.IsWindow(wh):
        raise RuntimeError('INVALID_HWND: the target window no longer exists')
    rect=RECT()
    if not user32.GetWindowRect(wh,ctypes.byref(rect)):
        raise RuntimeError('GetWindowRect failed')
    width=rect.right-rect.left
    height=rect.bottom-rect.top
    if width < 100 or height < 70 or width*height>24_000_000:
        raise RuntimeError(f'INVALID_WINDOW_SIZE: {width} x {height}')
    desktop_dc=user32.GetWindowDC(wh)
    if not desktop_dc:
        raise RuntimeError('GetWindowDC failed')
    mem_dc=gdi32.CreateCompatibleDC(desktop_dc)
    if not mem_dc:
        user32.ReleaseDC(wh,desktop_dc)
        raise RuntimeError('CreateCompatibleDC failed')
    bits=ctypes.c_void_p()
    bmi=BITMAPINFO()
    bmi.bmiHeader.biSize=ctypes.sizeof(BITMAPINFOHEADER)
    bmi.bmiHeader.biWidth=width
    bmi.bmiHeader.biHeight=-height  # top-down bitmap, physical pixel coords
    bmi.bmiHeader.biPlanes=1
    bmi.bmiHeader.biBitCount=32
    bmi.bmiHeader.biCompression=0
    bitmap=gdi32.CreateDIBSection(desktop_dc,ctypes.byref(bmi),0,ctypes.byref(bits),None,0)
    if not bitmap:
        gdi32.DeleteDC(mem_dc)
        user32.ReleaseDC(wh,desktop_dc)
        raise RuntimeError('CreateDIBSection failed')
    old=None
    try:
        old=gdi32.SelectObject(mem_dc,bitmap)
        # PrintWindow may paint on top of blank DIB; try FULLCONTENT before 0.
        successful=False
        for flag in (2,0):
            ctypes.memset(bits.value,0,width*height*4)
            result=user32.PrintWindow(wh,mem_dc,flag)
            if result:
                raw=ctypes.string_at(bits,width*height*4)
                im=Image.frombytes('RGBA',(width,height),raw,'raw','BGRA').convert('RGB')
                sample=im.copy();sample.thumbnail((160,160))
                if sample.getcolors(maxcolors=2) is None or len(sample.getcolors(maxcolors=2))>1:
                    successful=True
                    im.save(output_path,format='PNG')
                    break
        if not successful:
            raise RuntimeError('BLANK_PRINTWINDOW: target produced no non-flat pixels')
    finally:
        if old:
            gdi32.SelectObject(mem_dc,old)
        gdi32.DeleteObject(bitmap)
        gdi32.DeleteDC(mem_dc)
        user32.ReleaseDC(wh,desktop_dc)


def capture_window(hwnd,output_path=None,timeout_seconds=12):
    from evidence import make_path, verify_image
    import provenance
    _windows_only()
    matches=[x for x in list_windows(include_hidden=True,include_untitled=True) if x['hwnd']==int(hwnd)]
    if not matches:
        return {'status':'INVALID_HWND','message':'No such top-level window. No window was opened or focused.'}
    target=matches[0]
    if not target['visible']:
        return {'status':'HEADLESS_NO_WINDOW','window':target,'message':'Target HWND is hidden and cannot be treated as a rendered window. Use render_terminal_log or render_proxy_flows; do NOT open a terminal.'}
    if target['minimized']:
        return {'status':'MINIMIZED_WINDOW_UNAVAILABLE','window':target,'message':'No reliable pixels from a minimized window via PrintWindow. Do not restore or focus.'}
    dest=make_path('window',output_path)
    temp=dest.with_suffix('.partial.png')
    user32,_,_=_init()
    user32.GetForegroundWindow.restype=wintypes.HWND
    foreground_before=int(user32.GetForegroundWindow() or 0)
    try:
        command=[sys.executable,str(Path(__file__).resolve()),'--worker',str(int(hwnd)),str(temp)]
        completed=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=max(2,min(30,int(timeout_seconds))))
        if completed.returncode!=0:
            return {'status':'UNRENDERABLE_WINDOW','window':target,'message':completed.stderr.strip()[-1200:] or 'PrintWindow returned error','foreground_unchanged':int(user32.GetForegroundWindow() or 0)==foreground_before}
        if not temp.exists():
            return {'status':'CAPTURE_FAILED','window':target,'message':'PrintWindow returned no file.'}
        check=verify_image(str(temp))
        if not check['valid']:
            return {'status':'BLANK_CAPTURE','window':target,'message':'Capture failed content validation. No fake screenshot is returned.','verification':check}
        temp.replace(dest)
        ledger = provenance.record(dest, 'native_screenshot', 'win32_printwindow', details={
            'hwnd':int(hwnd), 'pid':target['pid'], 'window_title':target['title'],
            'window_class':target['class_name'], 'occluded_possible':True,
            'not_raised_or_focused_by_tool':True})
        return {'status':'OK','provenance_path':ledger,'poc_primary':True,'source_type':'native_printwindow','method':'PrintWindow PW_RENDERFULLCONTENT / fallback standard','path':str(dest),'window':target,'foreground_unchanged':int(user32.GetForegroundWindow() or 0)==foreground_before,'verify':verify_image(str(dest))}
    except subprocess.TimeoutExpired:
        return {'status':'CAPTURE_TIMEOUT','window':target,'message':'Win32 capture worker timed out and was killed. Foreground unchanged.'}
    finally:
        if temp.exists():
            try: temp.unlink()
            except OSError: pass


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--worker':
        try:
            _print_window_in_worker(int(sys.argv[2]),sys.argv[3])
        except Exception as exc:
            print(f'{type(exc).__name__}: {exc}',file=sys.stderr)
            raise SystemExit(1)
    else:
        print('Only the ProofFrame MCP server should invoke this backend.',file=sys.stderr)
        raise SystemExit(2)
