// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"bytes"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/proto"
	"github.com/PikoSystem/pikoprobe/web"
)

func parsePages() (map[string]*template.Template, error) {
	funcs := template.FuncMap{
		"ago": func(t time.Time) string {
			if t.IsZero() {
				return "never"
			}
			d := time.Since(t)
			switch {
			case d < time.Minute:
				return "just now"
			case d < time.Hour:
				return fmt.Sprintf("%d min ago", int(d.Minutes()))
			case d < 48*time.Hour:
				return fmt.Sprintf("%d h ago", int(d.Hours()))
			}
			return t.UTC().Format("2006-01-02")
		},
		"utc": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
		"dict": func(kv ...any) (map[string]any, error) {
			if len(kv)%2 != 0 {
				return nil, fmt.Errorf("dict needs key and value pairs")
			}
			m := map[string]any{}
			for i := 0; i < len(kv); i += 2 {
				k, ok := kv[i].(string)
				if !ok {
					return nil, fmt.Errorf("dict keys must be strings")
				}
				m[k] = kv[i+1]
			}
			return m, nil
		},
	}
	pages := map[string]*template.Template{}
	for _, name := range []string{"matrix", "probes", "history"} {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(web.FS, "templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, err
		}
		pages[name] = t
	}
	return pages, nil
}

// page is the data every template receives.
type page struct {
	Title       string
	Description string
	Robots      string
	Canonical   string
	Site        string
	Version     string
	Nav         string
	Data        any
}

func (s *Server) render(w http.ResponseWriter, name string, p page) {
	p.Site, p.Version = s.opt.SiteName, proto.Version
	if !s.opt.Public {
		p.Robots = "noindex, nofollow"
	}
	var buf bytes.Buffer
	if err := s.pages[name].ExecuteTemplate(&buf, "layout", p); err != nil {
		s.internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(buf.Bytes())
}

func (s *Server) canonical(path string) string {
	if s.opt.BaseURL == "" {
		return ""
	}
	return s.opt.BaseURL + path
}

type cellView struct {
	Text, Loss, Class, Link, Title string
}

type rowView struct {
	Name  string
	Sub   string
	Cells []cellView
}

type gridView struct {
	Columns []string
	Rows    []rowView
}

func fmtMs(v float64) string {
	if v < 10 {
		return fmt.Sprintf("%.1f ms", v)
	}
	return fmt.Sprintf("%.0f ms", v)
}

func historyLink(probeID, mid string) string {
	return "/history?" + url.Values{"probe": {probeID}, "mid": {mid}}.Encode()
}

func makeCell(c *publicCell, from, to string) cellView {
	if c == nil {
		return cellView{Text: "–", Class: "none", Title: "no data"}
	}
	v := cellView{Link: historyLink(c.ProbeID, c.MID)}
	switch {
	case c.Received == 0:
		v.Text, v.Class = "down", "down"
	case c.P50 == nil:
		v.Text, v.Class = "ok", "good"
	default:
		v.Text = fmtMs(*c.P50)
		switch {
		case *c.P50 < 30:
			v.Class = "good"
		case *c.P50 < 100:
			v.Class = "mid"
		default:
			v.Class = "slow"
		}
	}
	if c.Loss > 0 {
		v.Loss = fmt.Sprintf("%.0f%% loss", c.Loss*100)
		if c.Received > 0 && c.Loss >= 0.05 {
			v.Class = "lossy"
		}
	}
	v.Title = fmt.Sprintf("%s to %s: %s, %d samples", from, to, v.Text, c.Samples)
	if v.Loss != "" {
		v.Title += ", " + v.Loss
	}
	return v
}

func probeSub(p publicProbe) string {
	parts := []string{}
	for _, s := range []string{p.City, p.Country, p.Provider} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, ", ")
}

func (s *Server) pageMatrix(w http.ResponseWriter, r *http.Request) {
	probes, byID, err := s.publicProbes(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	names, targets, err := s.targetNames(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	cells, err := s.publicCells(r.Context(), byID, names)
	if err != nil {
		s.internalError(w, err)
		return
	}
	idx := map[string]*publicCell{}
	for i := range cells {
		idx[cells[i].ProbeID+"|"+cells[i].MID] = &cells[i]
	}
	var active []publicProbe
	for _, p := range probes {
		if p.Online || hasCells(cells, p.ID) {
			active = append(active, p)
		}
	}
	sort.Slice(active, func(i, j int) bool { return active[i].Name < active[j].Name })

	var mesh gridView
	if len(active) > 1 {
		for _, p := range active {
			mesh.Columns = append(mesh.Columns, p.Name)
		}
		for _, src := range active {
			row := rowView{Name: src.Name, Sub: probeSub(src)}
			for _, dst := range active {
				if dst.ID == src.ID {
					row.Cells = append(row.Cells, cellView{Text: "·", Class: "self"})
					continue
				}
				row.Cells = append(row.Cells, makeCell(idx[src.ID+"|mesh:"+dst.ID], src.Name, dst.Name))
			}
			mesh.Rows = append(mesh.Rows, row)
		}
	}
	var tg gridView
	if len(targets) > 0 && len(active) > 0 {
		for _, p := range active {
			tg.Columns = append(tg.Columns, p.Name)
		}
		for _, t := range targets {
			row := rowView{Name: t.Name, Sub: string(t.Kind) + " " + t.Target}
			for _, p := range active {
				row.Cells = append(row.Cells, makeCell(idx[p.ID+"|t:"+t.ID], p.Name, t.Name))
			}
			tg.Rows = append(tg.Rows, row)
		}
	}
	online := 0
	for _, p := range probes {
		if p.Online {
			online++
		}
	}
	s.render(w, "matrix", page{
		Title:       s.opt.SiteName + ": live latency matrix between datacenters",
		Description: fmt.Sprintf("Live ping latency and packet loss between %d network probes, measured every minute by PikoProbe, with history for every pair.", len(probes)),
		Canonical:   s.canonical("/"),
		Nav:         "matrix",
		Data: map[string]any{
			"Mesh": mesh, "Targets": tg, "Window": "15 minutes", "Generated": s.now().UTC(),
			"Probes": len(probes), "Online": online,
		},
	})
}

func hasCells(cells []publicCell, probeID string) bool {
	for _, c := range cells {
		if c.ProbeID == probeID {
			return true
		}
	}
	return false
}

func (s *Server) pageProbes(w http.ResponseWriter, r *http.Request) {
	probes, _, err := s.publicProbes(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.render(w, "probes", page{
		Title:       s.opt.SiteName + ": network probes",
		Description: fmt.Sprintf("The %d PikoProbe measurement probes in this network, with their location, provider and status.", len(probes)),
		Canonical:   s.canonical("/probes"),
		Nav:         "probes",
		Data:        probes,
	})
}

type tick struct {
	Pos   float64
	Label string
}

type bar struct{ X, Y, W, H float64 }

type chartView struct {
	W, H, Left, Top, PlotW, PlotH float64
	Avg, Max                      string
	Loss                          []bar
	YTicks, XTicks                []tick
	Empty                         bool
}

// buildChart renders the history as SVG geometry on the server, so the
// page needs no JavaScript.
func buildChart(pts []historyPoint, from, to time.Time) chartView {
	c := chartView{W: 860, H: 280, Left: 56, Top: 12}
	c.PlotW, c.PlotH = c.W-c.Left-12, c.H-c.Top-32
	maxV := 0.0
	for _, p := range pts {
		for _, v := range []*float64{p.Avg, p.Max} {
			if v != nil && *v > maxV {
				maxV = *v
			}
		}
	}
	if maxV == 0 {
		c.Empty = len(pts) == 0
		maxV = 1
	}
	maxV = niceCeil(maxV * 1.05)
	span := to.Sub(from).Seconds()
	x := func(t time.Time) float64 { return c.Left + c.PlotW*t.Sub(from).Seconds()/span }
	y := func(v float64) float64 { return c.Top + c.PlotH*(1-v/maxV) }
	var avg, mx []string
	for _, p := range pts {
		px := x(p.Time)
		if p.Avg != nil {
			avg = append(avg, fmt.Sprintf("%.1f,%.1f", px, y(*p.Avg)))
		}
		if p.Max != nil {
			mx = append(mx, fmt.Sprintf("%.1f,%.1f", px, y(*p.Max)))
		}
		if p.Loss > 0 {
			h := c.PlotH * 0.25 * p.Loss
			c.Loss = append(c.Loss, bar{X: px - 1.5, Y: c.Top + c.PlotH - h, W: 3, H: h})
		}
	}
	c.Avg, c.Max = strings.Join(avg, " "), strings.Join(mx, " ")
	for i := 0; i <= 4; i++ {
		v := maxV * float64(i) / 4
		c.YTicks = append(c.YTicks, tick{Pos: y(v), Label: fmtMs(v)})
	}
	layout := "15:04"
	if span > 2*86400 {
		layout = "Jan 2"
	}
	for i := 0; i <= 5; i++ {
		t := from.Add(time.Duration(float64(to.Sub(from)) * float64(i) / 5))
		c.XTicks = append(c.XTicks, tick{Pos: x(t), Label: t.UTC().Format(layout)})
	}
	return c
}

func niceCeil(v float64) float64 {
	if v <= 0 {
		return 1
	}
	exp := math.Pow(10, math.Floor(math.Log10(v)))
	for _, m := range []float64{1, 2, 2.5, 5, 10} {
		if v <= m*exp {
			return m * exp
		}
	}
	return 10 * exp
}

func (s *Server) pageHistory(w http.ResponseWriter, r *http.Request) {
	q, err := s.parseHistory(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_, byID, err := s.publicProbes(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	src, ok := byID[q.ProbeID]
	if !ok {
		http.NotFound(w, r)
		return
	}
	names, _, err := s.targetNames(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	dst := names[q.MID]
	if id, ok := strings.CutPrefix(q.MID, "mesh:"); ok {
		dst = byID[id].Name
	}
	if dst == "" {
		http.NotFound(w, r)
		return
	}
	pts, err := s.history(r.Context(), q)
	if err != nil {
		s.internalError(w, err)
		return
	}
	var sent, recv, n int
	var sum, worst float64
	for _, p := range pts {
		sent += p.Sent
		recv += p.Received
		if p.Avg != nil {
			sum += *p.Avg
			n++
		}
		if p.Max != nil && *p.Max > worst {
			worst = *p.Max
		}
	}
	stats := map[string]string{"avg": "–", "max": "–", "loss": "–"}
	if n > 0 {
		stats["avg"] = fmtMs(sum / float64(n))
		stats["max"] = fmtMs(worst)
	}
	if sent > 0 {
		stats["loss"] = fmt.Sprintf("%.2f%%", 100*(1-float64(recv)/float64(sent)))
	}
	type rangeLink struct {
		Label, Link string
		Active      bool
	}
	var links []rangeLink
	for _, rg := range ranges {
		links = append(links, rangeLink{Label: rg.Label, Active: rg.Name == q.Range,
			Link: "/history?" + url.Values{"probe": {q.ProbeID}, "mid": {q.MID}, "range": {rg.Name}}.Encode()})
	}
	label := ""
	for _, rg := range ranges {
		if rg.Name == q.Range {
			label = rg.Label
		}
	}
	p := page{
		Title:       fmt.Sprintf("%s to %s: latency history (%s)", src.Name, dst, label),
		Description: fmt.Sprintf("Round-trip time and loss from %s to %s over the last %s, measured by PikoProbe.", src.Name, dst, label),
		Robots:      "noindex, follow",
		Nav:         "matrix",
		Data: map[string]any{
			"Src": src.Name, "SrcSub": probeSub(src), "Dst": dst, "Range": label, "Links": links,
			"Chart": buildChart(pts, q.From, q.To), "Stats": stats, "Step": q.Step.String(),
			"API": "/api/v1/history?" + url.Values{"probe": {q.ProbeID}, "mid": {q.MID}, "range": {q.Range}}.Encode(),
		},
	}
	s.render(w, "history", p)
}

// Pair history pages are thin and near-identical, so they are never indexed
// (see docs/DESIGN.md, section 7). The overview pages are indexable only on
// a public instance.
func (s *Server) handleRobots(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	var b strings.Builder
	b.WriteString("User-agent: *\nDisallow: /api/\nDisallow: /v1/\n")
	if s.opt.Public && s.opt.BaseURL != "" {
		b.WriteString("\nSitemap: " + s.opt.BaseURL + "/sitemap.xml\n")
	}
	w.Write([]byte(b.String()))
}

func (s *Server) handleSitemap(w http.ResponseWriter, r *http.Request) {
	if !s.opt.Public || s.opt.BaseURL == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>%s/</loc></url>
<url><loc>%s/probes</loc></url>
</urlset>
`, s.opt.BaseURL, s.opt.BaseURL)
}
