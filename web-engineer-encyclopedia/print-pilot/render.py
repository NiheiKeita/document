"""Generate the 3-chapter A5 trial from the current walkthroughs.
Usage: python render.py [book-root] [output.pdf]
Requires Pandoc, WeasyPrint 68, and Noto Sans CJK JP.
"""
import re, sys, subprocess, html
from pathlib import Path
from weasyprint import HTML
from weasyprint.text.fonts import FontConfiguration

here = Path(__file__).resolve().parent
book = Path(sys.argv[1]).resolve() if len(sys.argv)>1 else here.parent
out = Path(sys.argv[2]).resolve() if len(sys.argv)>2 else Path("web-encyclopedia-sample.pdf").resolve()
chapters = ["03", "18", "21"]
base = "https://github.com/NiheiKeita/document/blob/docs/web-engineer-encyclopedia/web-engineer-encyclopedia/"
titles = {"03":"HTTP","18":"Cookie・セッション","21":"認証・認可"}
sections = {}
references = {}
cover = (here/"cover.md").read_text()
answers = (here/"answers.md").read_text()

def md(src):
    return subprocess.run(["pandoc","-f","gfm","-t","html5","--wrap=none"],input=src,text=True,capture_output=True,check=True).stdout

def markup(s):
    def sub(m):
        label,dest=m.groups()
        pre=dest.split("#",1)[0]
        if pre in [n+".md" for n in chapters]:
            dest="#ch"+pre[:2]
        elif not dest.startswith(("http:","https:","#")):
            dest=base+("walkthroughs/"+dest if not dest.startswith("../") else dest[3:])
        return f"[{label}]({dest})"
    return re.sub(r"\[([^\]]+)\]\(([^)]+)\)",sub,s)

def figure(code,n):
    labels=[]
    rows=[]
    for ln in code.splitlines():
        ln=ln.strip()
        if not ln or ln=="sequenceDiagram": continue
        if m:=re.fullmatch(r"participant (\w+) as (.+)",ln): labels.append(m.groups())
        elif m:=re.fullmatch(r"Note over (\w+): (.+)",ln): rows.append(("note",m[1],m[1],m[2]))
        elif m:=re.fullmatch(r"(\w+)(--?>?>?)(\w+): (.+)",ln): rows.append((m[2],m[1],m[3],m[4]))
        else: raise ValueError(ln)
    w=460
    x={key:73+i*(w-146)/(len(labels)-1) for i,(key,_) in enumerate(labels)}
    height=54+len(rows)*24
    els=[f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {height}" role="img" aria-label="{titles[n]}のやり取り">',
         f'<rect x="1" y="1" width="{w-2}" height="{height-2}" rx="9" fill="#f3f7f6" stroke="#cad8d5"/>']
    for key, label in labels:
        xx=x[key];els += [f'<line x1="{xx}" y1="37" x2="{xx}" y2="{height-13}" stroke="#a9b9b6" stroke-dasharray="4 4"/>',f'<rect x="{xx-60}" y="10" width="120" height="25" rx="5" fill="#d7e8e3"/>',f'<text x="{xx}" y="27" font-size="14" font-weight="bold" text-anchor="middle" fill="#102b32">{html.escape(label)}</text>']
    for idx,(kind,fr,to,label) in enumerate(rows):
        y=61+24*idx; a=x[fr]; b=x[to]; safe=html.escape(label)
        if kind=="note":
            mid=max(125,min(w-125,a)); els += [f'<rect x="{mid-102}" y="{y-17}" width="204" height="20" rx="5" fill="#fff5d8"/>',f'<text x="{mid}" y="{y-3}" font-size="13" text-anchor="middle" fill="#523c13">{safe}</text>']
        else:
            sign=1 if b>a else -1
            dash=' stroke-dasharray="4 3"' if kind.startswith("--") else ''
            els += [f'<text x="{(a+b)/2}" y="{y-4}" font-size="13" text-anchor="middle" fill="#16393f">{safe}</text>',f'<line x1="{a}" y1="{y}" x2="{b-sign*3}" y2="{y}" stroke="#32746a" stroke-width="1.6"{dash}/>',f'<path d="M {b} {y} l {-sign*7} -3.7 v 7.4 Z" fill="#32746a"/>']
    return "".join(els)+"</svg>"

def chapter(source,n):
    parts=re.split(r"^## ",source,flags=re.M)
    assert len(parts)==3
    title, intro=parts[0].strip().split("\n\n",1)
    title=title.removeprefix("# ")
    first,second=parts[1:]
    diagram=re.search(r"```mermaid\n(.*?)\n```",first,re.S)
    assert diagram
    caption={"03":"図1　一覧の取得と再確認（同じ版の例）","18":"図2　ログインと次の要求の対応","21":"図3　アプリ・IDサービス・業務APIの役割"}[n]
    art=f'<figure>{figure(diagram[1],n)}<figcaption>{caption}</figcaption></figure>'
    first=first.replace(diagram[0],"\nFIGURE_PLACEHOLDER\n")
    second,source_refs=second.split("\n参考：")
    references[n]=re.findall(r"\[([^\]]+)\]\((https?://[^)]+)\)",source_refs)
    first=md(markup("## "+first)).replace("<p>FIGURE_PLACEHOLDER</p>",art if n=="18" else "")
    second=(art if n!="18" else "")+md(markup("## "+second)).replace("<p><strong>確認問題：</strong>",'<p class="question"><strong>確認問題：</strong>')
    second=second.replace("</p>\n", "</p>\n")+'<p class="answer-link"><a href="#answers">確認問題の答えへ →</a> · <a href="#refs">一次資料へ →</a></p>'
    return f'<section class="sheet" id="ch{n}"><div class="eyebrow">CHAPTER {n}</div><h1>{html.escape(title.split("：",1)[0])}</h1><div class="subtitle">{html.escape(title.split("：",1)[1])}</div><div class="intro">{md(markup(intro))}</div>{first}</section><section class="sheet"><div class="eyebrow">CHAPTER {n} / {titles[n]}</div>{second}</section>'

contents=[]
for n in chapters:
    f=book/"walkthroughs"/(n+".md")
    contents.append(chapter(f.read_text(),n))
toc="".join(f'<a href="#ch{n}"><b>{n}</b> {titles[n]} <span class="page-ref"></span></a>' for n in chapters)
sources="".join(f'<h2>第{n}章　{titles[n]}</h2><ul>'+''.join(f'<li><a href="{html.escape(u)}">{html.escape(t)}</a></li>' for t,u in references[n])+'</ul>' for n in chapters)
document = f"""<!doctype html><html lang="ja"><meta charset="utf-8"><title>Webエンジニアの技術百科事典 試読版</title>
<style>
@page {{ size: A5; margin: 12mm 14mm 14mm; @bottom-center {{ content: 'WEB技術百科事典  /  試読版　　' counter(page); color:#4a686b; font-size:8pt; border-top:0.3pt solid #c7d5d3; padding-top:3mm; }} }}
@page :left {{ margin-right:17mm; margin-left:13mm; }} @page :right {{ margin-left:17mm; margin-right:13mm; }}
@page :first {{ @bottom-center {{ content: '特別試読版　｜　編集確認用'; }} }}
* {{ box-sizing:border-box; }}
body {{ font: 10.2pt/1.42 'Noto Sans CJK JP', sans-serif; color:#142a2e; margin:0; }}
.sheet {{ break-before:page; }}
.cover {{ border-top:5pt solid #0f655b; padding-top:5mm; }}
.eyebrow {{ font: bold 9pt 'Noto Sans CJK JP'; letter-spacing:.11em; color:#0f655b; margin:0 0 2mm; }}
h1 {{ font-size:22pt; line-height:1.23; margin:0 0 2mm; color:#102b32; }}
.cover h1 {{ font-size:25pt; margin:2mm 0; }}
h2 {{ font-size:13.5pt; line-height:1.35; margin:4mm 0 1.8mm; color:#0f534d; break-after:avoid; }}
.subtitle {{ font-size:12pt; color:#315c60; margin:0 0 4mm; }}
p {{ margin:0 0 2.5mm; widows:2; orphans:2; }}
.intro {{ border-left:2.2pt solid #398578; background:#eef6f4; padding:2mm 3mm; margin-bottom:3mm; font-size:9.7pt; }}
.intro p {{ margin:0; }}
#ch18 .intro {{ font-size:9.2pt; }} #ch18 pre code {{ font-size:8pt; }} #ch18 p {{ margin-bottom:1.4mm; }} #ch18 figure {{ margin-top:1mm; }} #ch18 svg {{ width:94%; display:block; margin:0 auto; }}
li {{ margin:0 0 1.3mm; }}
ol, ul {{ padding-left:5.7mm; margin:0 0 3mm; }}
li p {{ margin:0; }}
code {{ font-family:'DejaVu Sans Mono'; font-size:.88em; color:#123b36; background:#f0f4f4; overflow-wrap:anywhere; }}
pre {{ border:1px solid #c5d5d3; background:#f0f4f4; padding:2mm 2.2mm; margin:2mm 0; white-space:pre-wrap; overflow-wrap:anywhere; }}
figure {{ margin:2mm 0 0; break-inside:avoid; }}
svg {{ width:100%; height:auto; font-family: 'Noto Sans CJK JP'; }}
figcaption {{ font-size:8.4pt; margin-top:0.4mm; color:#31565c; }}
a {{ color:#075a55; }}
.question {{ background:#edf5f3; border-top:1pt solid #5d978e; margin-top:4mm; padding:2.6mm; }}
.answer-link {{ color:#376064; font-size:8.8pt; margin:1mm 0 0; }}
.toc a {{ display:block; border-top:0.5pt solid #b9ceca; padding:1.1mm 2mm; text-decoration:none; }}
.toc a:last-child {{ border-bottom:0.5pt solid #b9ceca; }}
.toc b {{ margin-right:3mm; color:#4b6c6c; }}
.page-ref {{ float:right; }}
.page-ref::after {{ content: target-counter(attr(data-target url), page); }}
.small {{ font-size:9pt; color:#426166; }}
</style>
<section class="cover"><div class="eyebrow">BOOK SAMPLE / THREE CHAPTERS</div>
<h1>Webエンジニアの<br>技術百科事典</h1>
<div class="subtitle">予約サイトでつながる<br>HTTP・Cookie・認証</div>{md(cover)}
<nav class="toc">{toc}</nav></section>
{"".join(contents)}
<section class="sheet" id="answers"><div class="eyebrow">REVIEW &amp; ANSWERS</div>{md(answers)}</section>
<section class="sheet" id="refs"><div class="eyebrow">SOURCE NOTES</div><h1>一次資料</h1><p class="small">章番号から探せる参照先。資料名を押すと、本文と対応する節が開きます。</p>{sources}<h2>ミニ索引</h2><p><a href="#ch03">ETag・304・キャッシュ</a>　｜　<a href="#ch18">Cookie・SameSite・セッション</a><br><a href="#ch21">OAuth 2.0・OIDC・PKCE</a>　｜　<a href="#answers">確認問題と答え</a></p></section>
</html>"""
document = re.sub(r'href="(#ch\d+)"><b>(\d+)</b> (.*?) <span class="page-ref"></span>',r'href="\1"><b>\2</b> \3 <span class="page-ref" data-target="\1"></span>',document)
doc=HTML(string=document).render(font_config=FontConfiguration())
if len(doc.pages) != 9:
    raise ValueError(f"A5 pilot should have 9 pages, got {len(doc.pages)}. Check shifts, then adjust layout.")
doc.write_pdf(out, pdf_variant="pdf/ua-1")
