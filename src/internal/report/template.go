package report

import (
	_ "embed"
	"html/template"
)

//go:embed report.html.tmpl
var reportHTMLTemplate string

var reportTmpl = template.Must(template.New("toxic_flow_report").Parse(reportHTMLTemplate))
