#!/usr/bin/env python3
"""Reproducibly prepare offline Natural Earth/flag-icons assets; stdlib + headless Edge."""
import argparse
import base64
import collections
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zipfile

MAP_SHA = "b8d421aca6e9e08e8cdf09cc26af111cc3e0deba4fe915611d58ade71e8a4db0"
FLAG_SHA = "85eb978343013df612ac9afcec2f51c42d280fd1ba33028f3fa9bd4cceab1903"
WIDTH, HEIGHT = 1400, 700
FLAG_W, FLAG_H, FLAG_COLS = 32, 24, 16

def verify(path, sha):
    if hashlib.sha256(path.read_bytes()).hexdigest() != sha:
        raise ValueError("Pinned source checksum mismatch: " + str(path))

def equal_earth(lon, lat):
    a1, a2, a3, a4 = 1.340264, -0.081106, 0.000893, 0.003796
    theta = math.asin(math.sqrt(3) / 2 * math.sin(math.radians(lat)))
    t2, lam = theta * theta, math.radians(lon)
    t6, t8 = t2 ** 3, t2 ** 4
    x = 2 * math.sqrt(3) * lam * math.cos(theta) / (3 * (a1 + 3*a2*t2 + 7*a3*t6 + 9*a4*t8))
    y = theta * (a1 + a2*t2 + a3*t6 + a4*t8)
    return x, y

def project(lon, lat):
    x, y = equal_earth(lon, max(-90, min(90, lat)))
    xmax = equal_earth(180, 0)[0]
    ymax = equal_earth(0, 90)[1]
    scale = min((WIDTH-16)/(2*xmax), (HEIGHT-16)/(2*ymax))
    return WIDTH/2 + x*scale, HEIGHT/2 - y*scale

def code_for(props):
    for key in ("ISO_A2_EH", "ISO_A2"):
        s = props.get(key, "")
        if re.fullmatch(r"[A-Z]{2}", s):
            return s
    return None

def polygons(geometry):
    if geometry["type"] == "Polygon":
        return [geometry["coordinates"]]
    if geometry["type"] == "MultiPolygon":
        return geometry["coordinates"]
    return []

def fill_polygon(bitmap, rings, ident):
    # Scanline even-odd fill, including interior holes. No external renderer.
    scan = collections.defaultdict(list)
    for ring in rings:
        if len(ring) < 3:
            continue
        xy = [project(*point[:2]) for point in ring]
        for (x0,y0), (x1,y1) in zip(xy, xy[1:]+xy[:1]):
            if y0 == y1:
                continue
            if y0 > y1:
                x0,y0,x1,y1 = x1,y1,x0,y0
            slope = (x1-x0)/(y1-y0)
            start=max(0,math.ceil(y0-.5))
            stop=min(HEIGHT,math.ceil(y1-.5))
            for y in range(start,stop):
                scan[y].append(x0+(y+.5-y0)*slope)
    written = 0
    for y, xs in scan.items():
        xs.sort()
        for a,b in zip(xs[0::2],xs[1::2]):
            left=max(0,math.ceil(a-.5))
            right=min(WIDTH,math.ceil(b-.5))
            if right>left:
                bitmap[y*WIDTH+left:y*WIDTH+right]=bytes([ident])*(right-left)
                written += right-left
    return written

def write_map(source, out):
    features=json.loads(source.read_text(encoding="utf8"))["features"]
    codes=sorted({c for f in features if (c:=code_for(f["properties"]))})
    assert len(codes)<=253
    ids={c:i+2 for i,c in enumerate(codes)}
    pixels=bytearray(WIDTH*HEIGHT)
    labels={}
    for f in features:
        p=f["properties"]
        code=code_for(p)
        ident=ids.get(code,1)
        area=sum(fill_polygon(pixels,poly,ident) for poly in polygons(f["geometry"]))
        if code and p.get("LABEL_X") is not None and p.get("LABEL_Y") is not None:
            # Choose label anchor of largest mapped unit for ISO duplicates.
            if code not in labels or area>labels[code][0]:
                x,y=project(float(p["LABEL_X"]),float(p["LABEL_Y"]))
                labels[code]=(area,p.get("ADMIN") or p.get("NAME_EN") or code,
                              min(WIDTH-1,max(0,round(x))),min(HEIGHT-1,max(0,round(y))))
    counts=collections.Counter(pixels)
    body=bytearray(b"FGM1"+struct.pack("<HHH",WIDTH,HEIGHT,len(codes)))
    for code in codes:
        _,name,x,y=labels.get(code,(0,code,WIDTH//2,HEIGHT//2))
        raw=name.encode("utf8")
        body.extend(code.encode("ascii")+struct.pack("<H",len(raw))+raw)
        body.extend(struct.pack("<HHI",x,y,counts[ids[code]]))
    # Run-length encoding across rows. 0 ocean; 1 neutral/unassigned land.
    i=0
    while i<len(pixels):
        j=i+1
        while j<len(pixels) and j-i<65535 and pixels[j]==pixels[i]:
            j+=1
        body.extend(struct.pack("<HB",j-i,pixels[i]))
        i=j
    out.write_bytes(body)
    print("Map:",len(codes),"ISO codes,",len(body),"bytes;",
          sum(counts[ids[c]]==0 for c in codes),"subpixel labels")

def write_flags(source,out,license_out,edge):
    with zipfile.ZipFile(source) as z:
        files=sorted(x for x in z.namelist() if re.search(r"/flags/4x3/[a-z]{2}\.svg$",x))
        codes=[Path(f).stem.upper() for f in files]
        svgs=[base64.b64encode(z.read(f)).decode("ascii") for f in files]
        license_name=next(x for x in z.namelist() if x.count("/")==1 and x.endswith("/LICENSE"))
        license_out.write_bytes(z.read(license_name))
    rows=(len(codes)+FLAG_COLS-1)//FLAG_COLS
    w,h=FLAG_COLS*FLAG_W,rows*FLAG_H
    # Render exact SVG shapes into a transparent atlas using local isolated
    # headless Chromium canvas. No external image/network requests.
    script="""<!doctype html><html><head><meta charset=utf-8></head><body><pre id=result>pending</pre><script>
const flags=FLAGS, canvas=document.createElement('canvas');
canvas.width=W; canvas.height=H;
const ctx=canvas.getContext('2d',{willReadFrequently:true});
Promise.all(flags.map((svg,i)=>new Promise((resolve,reject)=>{
 const img=new Image(); img.onload=()=>{ctx.drawImage(img,(i%COLS)*FW,Math.floor(i/COLS)*FH,FW,FH);resolve()}; 
 img.onerror=reject; img.src='data:image/svg+xml;base64,'+svg;
}))).then(()=>{
 const bytes=ctx.getImageData(0,0,W,H).data;let result=''; 
 for(let o=0;o<bytes.length;o+=8192)result+=String.fromCharCode(...bytes.slice(o,o+8192));
 document.getElementById('result').textContent=btoa(result);
 document.querySelector('script').remove();
}).catch(e=>document.getElementById('result').textContent='error');
</script></body></html>"""
    script=script.replace("FLAGS",json.dumps(svgs)).replace("W; canvas.height=H","%s; canvas.height=%s"%(w,h))
    script=script.replace("(i%COLS)*FW,Math.floor(i/COLS)*FH,FW,FH",f"(i%{FLAG_COLS})*{FLAG_W},Math.floor(i/{FLAG_COLS})*{FLAG_H},{FLAG_W},{FLAG_H}")
    script=script.replace("getImageData(0,0,W,H)",f"getImageData(0,0,{w},{h})")
    with tempfile.TemporaryDirectory(prefix="fluorite-flag-render-") as temp:
        html=Path(temp)/"flags.html"
        html.write_text(script,encoding="utf8")
        cmd=[str(edge),"--headless=new","--disable-gpu","--disable-background-networking","--disable-sync",
             "--disable-component-update","--no-first-run","--no-default-browser-check",
             "--user-data-dir="+str(Path(temp)/"profile"),"--virtual-time-budget=10000","--dump-dom",html.as_uri()]
        result=subprocess.run(cmd,capture_output=True,text=True,encoding="utf8",errors="replace",timeout=45,
                              creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0),check=True)
    m=re.search(r'<pre id="result">([A-Za-z0-9+/=]+)</pre>',result.stdout)
    if not m:
        raise ValueError("Headless SVG atlas did not produce pixels")
    rgba=base64.b64decode(m.group(1),validate=True)
    assert len(rgba)==w*h*4
    # Per-flag RGBA order in one atlas, RLE pixels to keep binary small.
    body=bytearray(b"FGF1"+struct.pack("<HHHHH",FLAG_W,FLAG_H,FLAG_COLS,rows,len(codes)))
    body.extend("".join(codes).encode("ascii"))
    i=0
    while i<len(rgba):
        j=i+4
        while j<len(rgba) and (j-i)//4<65535 and rgba[j:j+4]==rgba[i:i+4]:
            j+=4
        body.extend(struct.pack("<H",(j-i)//4)+rgba[i:i+4])
        i=j
    out.write_bytes(body)
    print("Flags:",len(codes),"codes,",len(body),"bytes,",w,"x",h)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--map",type=Path,required=True)
    p.add_argument("--flags",type=Path,required=True)
    p.add_argument("--edge",type=Path,required=True)
    p.add_argument("--output",type=Path,default=Path(__file__).resolve().parent)
    a=p.parse_args()
    verify(a.map,MAP_SHA);verify(a.flags,FLAG_SHA)
    a.output.mkdir(parents=True,exist_ok=True)
    write_map(a.map,a.output/"countries.bin")
    write_flags(a.flags,a.output/"flags.bin",a.output/"LICENSE.flag-icons",a.edge)
if __name__=="__main__":
    main()