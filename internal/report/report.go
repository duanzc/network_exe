package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
	"time"
	"unicode"
)

// KV is a summary key/value pair.
type KV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Section is one table in the report.
type Section struct {
	Title   string     `json:"title"`
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
	Note    string     `json:"note"`
}

// EnvInfo describes the test environment.
type EnvInfo struct {
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
	Gateway  string `json:"gateway"`
	DNS      string `json:"dns"`
	OS       string `json:"os"`
	Tool     string `json:"tool"`
}

// Payload is the report document model sent from the frontend.
type Payload struct {
	Title       string    `json:"title"`
	Kind        string    `json:"kind"`
	Target      string    `json:"target"`
	StartedAt   string    `json:"startedAt"`
	DurationMs  float64   `json:"durationMs"`
	Conclusion  string    `json:"conclusion"`
	Overall     string    `json:"overall"` // pass | warn | fail | info
	Summary     []KV      `json:"summary"`
	Suggestions []string  `json:"suggestions"`
	Sections    []Section `json:"sections"`
	Env         EnvInfo   `json:"env"`
	GeneratedAt string    `json:"generatedAt"`
}

// Normalize trims oversized tables to keep the report manageable.
func Normalize(p *Payload) {
	if p.GeneratedAt == "" {
		p.GeneratedAt = time.Now().Format("2006-01-02 15:04:05")
	}
	if p.Title == "" {
		p.Title = "NetProbe 网络测试报告"
	}
	if p.Overall == "" {
		p.Overall = "info"
	}
	for si := range p.Sections {
		s := &p.Sections[si]
		if len(s.Rows) > 2000 {
			extra := len(s.Rows) - 2000
			s.Rows = s.Rows[:2000]
			s.Note = strings.TrimSpace(s.Note + fmt.Sprintf("（数据较多，仅保留前 2000 行，共省略 %d 行）", extra))
		}
	}
}

// DefaultFilename builds a friendly default file name.
func DefaultFilename(p Payload, ext string) string {
	sanitize := func(s string) string {
		s = strings.TrimSpace(s)
		var b strings.Builder
		for _, r := range s {
			switch {
			case unicode.IsLetter(r) || unicode.IsDigit(r):
				b.WriteRune(r)
			case r == '.' || r == '-' || r == '_':
				b.WriteRune(r)
			default:
				b.WriteRune('_')
			}
		}
		out := strings.Trim(b.String(), "_.")
		if len([]rune(out)) > 40 {
			out = string([]rune(out)[:40])
		}
		return out
	}
	parts := []string{"NetProbe"}
	if k := sanitize(p.Kind); k != "" {
		parts = append(parts, k)
	}
	if t := sanitize(p.Target); t != "" {
		parts = append(parts, t)
	}
	parts = append(parts, time.Now().Format("20060102-150405"))
	return strings.Join(parts, "_") + "." + ext
}

// Generate renders the report in html / json / csv / md.
func Generate(p Payload, format string) ([]byte, error) {
	Normalize(&p)
	switch strings.ToLower(format) {
	case "json":
		return json.MarshalIndent(p, "", "  ")
	case "csv":
		return genCSV(p)
	case "md", "markdown":
		return []byte(genMD(p)), nil
	case "html", "":
		return genHTML(p)
	}
	return nil, fmt.Errorf("不支持的导出格式：%s", format)
}

func genCSV(p Payload) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM for Excel
	w := csv.NewWriter(&buf)
	row := func(cells ...string) {
		_ = w.Write(cells)
	}
	row("NetProbe 网络测试报告", p.Title)
	row("测试类型", p.Kind)
	row("测试目标", p.Target)
	row("开始时间", p.StartedAt)
	row("耗时(ms)", fmt.Sprintf("%.0f", p.DurationMs))
	row("结论", p.Conclusion)
	row("生成时间", p.GeneratedAt)
	row("本机", p.Env.Hostname)
	row("本机 IP", p.Env.IP)
	row("网关", p.Env.Gateway)
	row("DNS", p.Env.DNS)
	row("工具", p.Env.Tool)
	row()
	if len(p.Summary) > 0 {
		row("汇总项", "值")
		for _, kv := range p.Summary {
			row(kv.Key, kv.Value)
		}
		row()
	}
	if len(p.Suggestions) > 0 {
		row("建议")
		for i, s := range p.Suggestions {
			row(fmt.Sprintf("%d", i+1), s)
		}
		row()
	}
	for _, sec := range p.Sections {
		row(sec.Title)
		row(sec.Columns...)
		for _, r := range sec.Rows {
			row(r...)
		}
		if sec.Note != "" {
			row("说明", sec.Note)
		}
		row()
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", "\\|", "\r", " ", "\n", " ").Replace(s)
}

func genMD(p Payload) string {
	var b strings.Builder
	b.WriteString("# " + p.Title + "\n\n")
	b.WriteString("| 项目 | 内容 |\n|---|---|\n")
	kv := func(k, v string) {
		b.WriteString("| " + mdEscape(k) + " | " + mdEscape(v) + " |\n")
	}
	kv("测试类型", p.Kind)
	kv("测试目标", p.Target)
	kv("开始时间", p.StartedAt)
	kv("生成时间", p.GeneratedAt)
	if p.Conclusion != "" {
		b.WriteString("\n> **结论**：" + p.Conclusion + "\n\n")
	}
	if len(p.Summary) > 0 {
		b.WriteString("## 测试汇总\n\n| 指标 | 值 |\n|---|---|\n")
		for _, it := range p.Summary {
			kv(it.Key, it.Value)
		}
		b.WriteString("\n")
	}
	if len(p.Suggestions) > 0 {
		b.WriteString("## 建议\n\n")
		for _, s := range p.Suggestions {
			b.WriteString("- " + s + "\n")
		}
		b.WriteString("\n")
	}
	for _, sec := range p.Sections {
		b.WriteString("## " + sec.Title + "\n\n")
		if len(sec.Columns) > 0 {
			b.WriteString("| " + strings.Join(escapeAll(sec.Columns), " | ") + " |\n")
			b.WriteString("|" + strings.Repeat("---|", len(sec.Columns)) + "\n")
			for _, r := range sec.Rows {
				cells := make([]string, len(sec.Columns))
				for i := range sec.Columns {
					if i < len(r) {
						cells[i] = mdEscape(r[i])
					}
				}
				b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
			}
			b.WriteString("\n")
		}
		if sec.Note != "" {
			b.WriteString("> " + sec.Note + "\n\n")
		}
	}
	b.WriteString("---\n本报告由 " + p.Env.Tool + " 生成 · 本机：" + p.Env.Hostname + "（" + p.Env.IP + "）\n")
	return b.String()
}

func escapeAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = mdEscape(s)
	}
	return out
}

var htmlTpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"levelClass": func(l string) string {
		switch l {
		case "pass", "ok":
			return "ok"
		case "warn":
			return "warn"
		case "fail":
			return "bad"
		}
		return "info"
	},
	"levelText": func(l string) string {
		switch l {
		case "pass", "ok":
			return "通过"
		case "warn":
			return "告警"
		case "fail":
			return "失败"
		}
		return "信息"
	},
	"join": strings.Join,
}).Parse(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#f1f5f9;color:#0f172a;font-family:"Microsoft YaHei","Segoe UI",system-ui,sans-serif;font-size:14px;line-height:1.6}
.wrap{max-width:1080px;margin:0 auto;padding:28px 20px 48px}
.card{background:#fff;border-radius:12px;box-shadow:0 1px 3px rgba(15,23,42,.08);padding:22px 26px;margin-bottom:16px}
h1{font-size:22px;margin:0 0 4px}
.sub{color:#64748b;font-size:13px}
.head{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap}
.badge{display:inline-block;padding:4px 12px;border-radius:999px;font-weight:600;font-size:13px;white-space:nowrap}
.badge.ok{background:#dcfce7;color:#15803d}.badge.warn{background:#fef3c7;color:#b45309}.badge.bad{background:#fee2e2;color:#b91c1c}.badge.info{background:#e0e7ff;color:#3730a3}
.conclusion{margin-top:14px;padding:12px 16px;border-radius:8px;background:#f8fafc;border-left:4px solid #2563eb;font-size:14px}
h2{font-size:16px;margin:0 0 12px;color:#1e293b}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:10px 20px}
.kv{padding:6px 0;border-bottom:1px dashed #e2e8f0}
.kv b{color:#64748b;font-weight:500;display:block;font-size:12px}
.kv span{font-size:14px;word-break:break-all}
table{width:100%;border-collapse:collapse;font-size:13px}
th{background:#f1f5f9;text-align:left;padding:8px 10px;font-weight:600;color:#334155;border-bottom:1px solid #e2e8f0;white-space:nowrap}
td{padding:7px 10px;border-bottom:1px solid #f1f5f9;word-break:break-all}
tr:hover td{background:#f8fafc}
.note{color:#64748b;font-size:12px;margin-top:8px}
ul{margin:6px 0 0;padding-left:20px}
.foot{color:#94a3b8;font-size:12px;text-align:center;margin-top:18px}
@media print{body{background:#fff}.card{box-shadow:none;border:1px solid #e2e8f0}}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="head">
      <div>
        <h1>{{.Title}}</h1>
        <div class="sub">{{.Kind}} · 目标 {{if .Target}}{{.Target}}{{else}}—{{end}} · {{.StartedAt}}</div>
      </div>
      <span class="badge {{levelClass .Overall}}">{{levelText .Overall}}</span>
    </div>
    {{if .Conclusion}}<div class="conclusion">{{.Conclusion}}</div>{{end}}
  </div>

  {{if .Summary}}
  <div class="card">
    <h2>测试汇总</h2>
    <div class="grid">
      {{range .Summary}}<div class="kv"><b>{{.Key}}</b><span>{{.Value}}</span></div>{{end}}
    </div>
  </div>
  {{end}}

  {{if .Suggestions}}
  <div class="card">
    <h2>处理建议</h2>
    <ul>{{range .Suggestions}}<li>{{.}}</li>{{end}}</ul>
  </div>
  {{end}}

  {{range .Sections}}
  <div class="card">
    <h2>{{.Title}}</h2>
    <div style="overflow-x:auto">
    <table>
      <thead><tr>{{range .Columns}}<th>{{.}}</th>{{end}}</tr></thead>
      <tbody>
        {{range .Rows}}<tr>{{range .}}<td>{{.}}</td>{{end}}</tr>{{end}}
      </tbody>
    </table>
    </div>
    {{if .Note}}<div class="note">{{.Note}}</div>{{end}}
  </div>
  {{end}}

  <div class="card">
    <h2>测试环境</h2>
    <div class="grid">
      <div class="kv"><b>主机名</b><span>{{.Env.Hostname}}</span></div>
      <div class="kv"><b>本机地址</b><span>{{.Env.IP}}</span></div>
      <div class="kv"><b>默认网关</b><span>{{.Env.Gateway}}</span></div>
      <div class="kv"><b>DNS</b><span>{{.Env.DNS}}</span></div>
      <div class="kv"><b>操作系统</b><span>{{.Env.OS}}</span></div>
      <div class="kv"><b>工具版本</b><span>{{.Env.Tool}}</span></div>
    </div>
  </div>
  <div class="foot">生成时间 {{.GeneratedAt}} · 本报告由 NetProbe 自动生成，仅供网络诊断参考</div>
</div>
</body>
</html>`))

func genHTML(p Payload) ([]byte, error) {
	var buf bytes.Buffer
	if err := htmlTpl.Execute(&buf, p); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
