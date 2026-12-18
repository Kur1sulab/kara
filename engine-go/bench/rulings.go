package bench

import (
	"fmt"
	"html"
	"strings"
)

// The ruling book is a static, self-contained HTML page generated from the
// same Package that WriteCase seals. It never runs a server and never carries
// external assets: Apple Glass semantic tokens are embedded, dark is the
// default theme, and the brand is the KARA text wordmark.

const rulingBookThemeTokens = `:root{
--glass-bg:#0B0D12;--glass-panel:rgba(22,25,32,.68);--glass-panel-strong:rgba(28,32,41,.82);--glass-panel-solid:#171B24;
--glass-line:rgba(242,244,248,.14);--glass-line-strong:rgba(242,244,248,.28);
--glass-text:#F2F4F8;--glass-muted:#A8B0BE;--glass-faint:#7B8492;
--glass-accent:#5AA9FF;--glass-accent-hover:#8BC4FF;--glass-inverse-text:#FFFFFF;
--glass-ok:#3DD68C;--glass-warn:#F0B429;--glass-danger:#FF6B6B;
--glass-inset:rgba(242,244,248,.06);
--radius-panel:16px;--radius-control:10px;--radius-tag:8px;
--font-body:-apple-system,"Helvetica Neue",system-ui,"PingFang SC",sans-serif;
--font-mono:ui-monospace,"JetBrains Mono",SFMono-Regular,Menlo,monospace;
--row:34px;--row-head:28px}
:root[data-theme="light"]{
--glass-bg:#F6F7F9;--glass-panel:rgba(255,255,255,.72);--glass-panel-strong:rgba(255,255,255,.90);--glass-panel-solid:#FFFFFF;
--glass-line:rgba(17,24,39,.16);--glass-line-strong:rgba(17,24,39,.30);
--glass-text:#111827;--glass-muted:#4B5563;--glass-faint:#5B6472;
--glass-accent:#0B5CCC;--glass-accent-hover:#08479D;--glass-inverse-text:#FFFFFF;
--glass-ok:#0F6B3F;--glass-warn:#8A5A00;--glass-danger:#B42318;
--glass-inset:rgba(17,24,39,.04)}
`

const rulingBookHead = `<!DOCTYPE html>
<html lang="zh-CN" data-theme="dark"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>KARA 裁定册</title>
<style>
/* 空境 KARA 裁定册：Apple Glass 语义令牌（深色默认、浅色覆写），纯色底，无渐变无发光。 */
` + rulingBookThemeTokens + `*{box-sizing:border-box}
html,body{margin:0;background:var(--glass-bg);color:var(--glass-text);
font:14px/1.55 var(--font-body);font-variant-numeric:tabular-nums;
-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
.wrap{max-width:1040px;margin:0 auto;padding:0 32px 72px}
.masthead{display:flex;justify-content:space-between;align-items:center;gap:24px;
padding:22px 0 11px;border-bottom:1px solid var(--glass-line);
font:10.5px/1 var(--font-mono);letter-spacing:.16em;text-transform:uppercase;color:var(--glass-faint)}
.brand-name{font-size:13px;font-weight:700;letter-spacing:.12em;color:var(--glass-text)}
.theme-toggle{font:10.5px/1 var(--font-mono);letter-spacing:.08em;text-transform:uppercase;
color:var(--glass-muted);background:var(--glass-panel);border:1px solid var(--glass-line);
border-radius:var(--radius-control);padding:7px 12px;cursor:pointer}
.theme-toggle:hover{color:var(--glass-text);border-color:var(--glass-line-strong)}
.cover{padding:64px 0 8px}
.kicker{font:10.5px/1 var(--font-mono);letter-spacing:.20em;text-transform:uppercase;
color:var(--glass-faint);margin:0 0 20px}
h1{font-size:38px;font-weight:700;line-height:1.1;letter-spacing:-.01em;margin:0 0 16px;color:var(--glass-text)}
.meta{color:var(--glass-muted);font:12px/1.85 var(--font-mono);letter-spacing:.01em;max-width:820px;
overflow-wrap:anywhere}
.meta code{color:var(--glass-text)}
.panel{background:var(--glass-panel);-webkit-backdrop-filter:blur(20px);backdrop-filter:blur(20px);
border:1px solid var(--glass-line);border-radius:16px;padding:18px 22px;margin:14px 0;
box-shadow:inset 0 1px 0 var(--glass-inset)}
.panel-strong{background:var(--glass-panel-strong)}
.panel h2{font-size:15px;font-weight:700;letter-spacing:.02em;margin:0 0 10px;color:var(--glass-text)}
.panel h3{font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;
margin:18px 0 8px;color:var(--glass-muted)}
.muted{color:var(--glass-muted)}
.faint{color:var(--glass-faint)}
.empty-state{border-style:dashed}
.empty-state p{margin:0;color:var(--glass-muted);max-width:720px}
.ruling-id{font-family:var(--font-mono);font-size:12.5px;letter-spacing:.02em;
color:var(--glass-text);overflow-wrap:anywhere}
.choice{display:inline-flex;align-items:center;gap:7px;margin-left:10px;
font:11.5px/1 var(--font-mono);letter-spacing:.06em;color:var(--glass-muted)}
.choice::before{content:"";width:6px;height:6px;border-radius:50%;background:var(--glass-accent);flex:none}
.fields{display:grid;grid-template-columns:120px 1fr;gap:0;margin:12px 0 0;
border-top:1px solid var(--glass-line)}
.fields dt{font:10.5px/34px var(--font-mono);letter-spacing:.10em;text-transform:uppercase;
color:var(--glass-faint);border-bottom:1px solid var(--glass-line)}
.fields dd{margin:0;min-height:34px;line-height:34px;color:var(--glass-text);
border-bottom:1px solid var(--glass-line);overflow-wrap:anywhere}
.fields dd code{font-family:var(--font-mono);font-size:12.5px;color:var(--glass-text)}
.evidence{list-style:none;margin:0;padding:0}
.evidence li{border:1px solid var(--glass-line);border-radius:var(--radius-control);
padding:10px 12px;margin:8px 0;background:var(--glass-panel-strong)}
.evidence .ref{display:block;font:10.5px/1.4 var(--font-mono);letter-spacing:.08em;
text-transform:uppercase;color:var(--glass-muted)}
.evidence pre{margin:6px 0 0;background:none;border:0;padding:0;
font:12px/1.6 var(--font-mono);color:var(--glass-text);white-space:pre-wrap;overflow-wrap:anywhere}
.pending-list{margin:0;padding-left:18px;color:var(--glass-text)}
.pending-list li{margin:6px 0;overflow-wrap:anywhere}
.pending-list code{font-family:var(--font-mono);font-size:12.5px;color:var(--glass-muted)}
footer{margin-top:48px;color:var(--glass-faint);font-size:11.5px;line-height:1.8;
border-top:1px solid var(--glass-line);padding-top:16px;font-family:var(--font-mono)}
@media print{:root{--glass-bg:#FFFFFF;--glass-panel:#FFFFFF;--glass-panel-strong:#FFFFFF;
--glass-text:#111827;--glass-muted:#4B5563;--glass-faint:#5B6472;--glass-line:rgba(17,24,39,.24)}
.panel{box-shadow:none}.theme-toggle{display:none}}
</style></head><body>
`

const rulingBookTail = `<footer>
本裁定册由 WriteCase 从案件包同一份 Package 生成；裁定数据与 evidence/decisions.json 同源，
并由 manifest.json 的 sha256_manifest 覆盖。原始行只读，未裁定不等于安全。
</footer></div>
<script>
(function(){
  var key="kara-rulings-theme";
  var root=document.documentElement;
  try{var saved=localStorage.getItem(key);if(saved==="light"||saved==="dark"){root.setAttribute("data-theme",saved);}}catch(e){}
  var btn=document.getElementById("theme-toggle");
  if(!btn){return;}
  btn.addEventListener("click",function(){
    var next=root.getAttribute("data-theme")==="light"?"dark":"light";
    root.setAttribute("data-theme",next);
    try{localStorage.setItem(key,next);}catch(e){}
  });
})();
</script>
</body></html>
`

func escapeHTML(s string) string { return html.EscapeString(s) }

// RenderRulingBook renders the static ruling book for one case package.
// Every ruling links back to immutable raw lines; pending contradictions are
// listed separately so "no ruling" is never rendered as "safe".
func RenderRulingBook(pkg *Package) (string, error) {
	if pkg == nil {
		return "", fmt.Errorf("案件包为空")
	}
	lines := lineByID(pkg)
	claims := make(map[string]Claim, len(pkg.Claims))
	for _, claim := range pkg.Claims {
		claims[claim.ID] = claim
	}
	pending := pendingConflicts(pkg)
	// Document-level state: an unresolved contradiction outranks everything,
	// an empty queue is its own state, and only a ruled queue without pending
	// conflicts is "ruled". Pending conflicts are never rendered as empty.
	state := "ruled"
	switch {
	case len(pending) > 0:
		state = "conflict"
	case len(pkg.Rulings) == 0:
		state = "empty"
	}

	var b strings.Builder
	b.WriteString(rulingBookHead)
	b.WriteString(fmt.Sprintf(`<div class="wrap" data-state="%s">`+"\n", state))
	b.WriteString(fmt.Sprintf(
		`<header class="masthead"><span><span class="brand-name">KARA</span> · 裁定册</span>`+
			`<span>案件 %s · %s</span><button type="button" class="theme-toggle" id="theme-toggle" aria-label="切换深浅主题">主题</button></header>`,
		escapeHTML(pkg.Version), escapeHTML(pkg.GeneratedAt)))
	b.WriteString(fmt.Sprintf(
		`<header class="cover"><div class="kicker">空境 · 本地离线裁定册</div><h1>人工裁定册</h1>`+
			`<div class="meta">案件版本 <code>%s</code> · 生成时间 <code>%s</code> · 已记录裁定 <code>%d</code> 条 · 待裁定矛盾 <code>%d</code> 条</div></header>`,
		escapeHTML(pkg.Version), escapeHTML(pkg.GeneratedAt), len(pkg.Rulings), len(pending)))

	if len(pkg.Rulings) == 0 {
		b.WriteString(`<section class="panel empty-state no-rulings" data-count="0">` +
			`<h2>尚无人工裁定</h2>` +
			`<p>本案件尚未记录带署名的人工裁定。未裁定不等于安全：请回到断言队列逐条核对原始行后再签署。</p></section>`)
	} else {
		b.WriteString(fmt.Sprintf(`<section id="rulings" data-count="%d">`, len(pkg.Rulings)))
		for _, ruling := range pkg.Rulings {
			b.WriteString(renderRulingCard(ruling, claims, lines))
		}
		b.WriteString(`</section>`)
	}

	b.WriteString(`<section id="pending" class="panel panel-strong"><h2>待裁定矛盾</h2>`)
	if len(pending) == 0 {
		b.WriteString(`<p class="muted">当前没有未裁定的矛盾断言。</p>`)
	} else {
		b.WriteString(`<ul class="pending-list">`)
		for _, claim := range pending {
			b.WriteString(fmt.Sprintf(`<li><code>%s</code> %s</li>`,
				escapeHTML(claim.ID), escapeHTML(claim.Statement)))
		}
		b.WriteString(`</ul>`)
	}
	b.WriteString(`</section>`)
	b.WriteString(rulingBookTail)
	return b.String(), nil
}

func pendingConflicts(pkg *Package) []Claim {
	var out []Claim
	for _, claim := range pkg.Claims {
		if claim.Certainty == CertaintyConflict && len(rulingFor(pkg, claim.ID)) == 0 {
			out = append(out, claim)
		}
	}
	return out
}

func renderRulingCard(ruling Ruling, claims map[string]Claim, lines map[string]RawLine) string {
	id := ruling.ID
	anchor := ""
	if id == "" {
		id = "（无 ID · 旧版裁定）"
	} else {
		anchor = fmt.Sprintf(` id="%s" data-ruling-id="%s"`, escapeHTML(id), escapeHTML(id))
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf(`<article class="panel panel-strong ruling"%s>`, anchor))
	b.WriteString(fmt.Sprintf(`<h2><span class="ruling-id">%s</span><span class="choice">%s</span></h2>`,
		escapeHTML(id), escapeHTML(ruling.Choice)))
	b.WriteString(`<dl class="fields">`)
	b.WriteString(fmt.Sprintf(`<dt>断言</dt><dd><code>%s</code> %s</dd>`,
		escapeHTML(ruling.ClaimID), escapeHTML(rulingClaimStatement(claims, ruling.ClaimID))))
	b.WriteString(fmt.Sprintf(`<dt>选择</dt><dd>%s</dd>`, escapeHTML(ruling.Choice)))
	b.WriteString(fmt.Sprintf(`<dt>署名</dt><dd>%s</dd>`, escapeHTML(ruling.By)))
	b.WriteString(fmt.Sprintf(`<dt>时间</dt><dd>%s</dd>`, escapeHTML(ruling.At)))
	reason := ruling.Reason
	if reason == "" {
		reason = "（未填写理由）"
	}
	b.WriteString(fmt.Sprintf(`<dt>理由</dt><dd>%s</dd>`, escapeHTML(reason)))
	if ruling.Note != "" {
		b.WriteString(fmt.Sprintf(`<dt>备注</dt><dd>%s</dd>`, escapeHTML(ruling.Note)))
	}
	b.WriteString(`</dl>`)
	b.WriteString(`<h3>原始行证据</h3>`)
	b.WriteString(renderRulingEvidence(ruling.Evidence, lines))
	b.WriteString(`</article>`)
	return b.String()
}

func rulingClaimStatement(claims map[string]Claim, id string) string {
	if claim, ok := claims[id]; ok {
		return claim.Statement
	}
	return "（断言未载入）"
}

func renderRulingEvidence(refs []LineRef, lines map[string]RawLine) string {
	if len(refs) == 0 {
		return `<p class="muted">未附原始行引用：该裁定只关联断言，没有回到具体原始行。</p>`
	}
	var b strings.Builder
	b.WriteString(`<ul class="evidence">`)
	for _, ref := range refs {
		// A ref is only labelled with raw text when its id, file and line
		// number all agree with the archived RawLine. A disagreeing ref is
		// shown as not loaded instead of borrowing another line's text.
		raw := "（原始行未载入）"
		lineState := "unloaded"
		if line, ok := lines[ref.ID]; ok && line.File == ref.File && line.Line == ref.Line {
			raw = line.Raw
			lineState = "loaded"
		}
		b.WriteString(fmt.Sprintf(`<li data-ref="%s" data-line-state="%s"><span class="ref">%s</span><pre>%s</pre></li>`,
			escapeHTML(ref.ID), lineState, escapeHTML(sourceLabel(ref)), escapeHTML(raw)))
	}
	b.WriteString(`</ul>`)
	return b.String()
}
