package controlplane

import (
	"bytes"
	"fmt"
	"strings"
)

// renderPDFReport writes a self-contained PDF 1.4 report (landscape A4, standard Courier and
// Helvetica-Bold fonts, no external dependencies) with a title block, metadata lines and a
// fixed-width table whose header repeats on every page. Non-ASCII characters are replaced with
// '?' because the standard fonts use WinAnsi encoding; long cells are truncated with '~'.
func renderPDFReport(title string, meta []string, headers []string, rows [][]string) []byte {
	var (
		pageW, pageH = 842.0, 595.0
		margin       = 28.0
		fontSize     = 6.5
		lineH        = 8.5
		charW        = fontSize * 0.6
	)
	const maxColChars = 48
	maxChars := int((pageW - 2*margin) / charW)

	// Column widths in characters: content-sized, capped, then shrunk to fit the page width.
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}
	for ri, r := range rows {
		if ri > 2000 { // sizing sample
			break
		}
		for i := range headers {
			if i < len(r) && len(r[i]) > widths[i] {
				widths[i] = len(r[i])
			}
		}
	}
	total := 0
	for i := range widths {
		widths[i] = max(3, min(widths[i], maxColChars))
		total += widths[i] + 1
	}
	for total > maxChars {
		big := 0
		for i := range widths {
			if widths[i] > widths[big] {
				big = i
			}
		}
		if widths[big] <= 4 {
			break
		}
		widths[big]--
		total--
	}
	fmtRow := func(cells []string) string {
		var b strings.Builder
		for i, w := range widths {
			v := ""
			if i < len(cells) {
				v = cells[i]
			}
			v = pdfASCII(v)
			if len(v) > w {
				v = v[:w-1] + "~"
			}
			b.WriteString(v)
			b.WriteString(strings.Repeat(" ", w-len(v)+1))
		}
		return strings.TrimRight(b.String(), " ")
	}

	headerLine := fmtRow(headers)
	rule := strings.Repeat("-", min(len(headerLine), maxChars))
	firstPageLines := int((pageH-2*margin-22-float64(len(meta)+1)*lineH)/lineH) - 3
	otherPageLines := int((pageH-2*margin)/lineH) - 4

	type page struct{ lines []string }
	var pages []page
	cur := page{}
	capacity := firstPageLines
	for _, r := range rows {
		if len(cur.lines) >= capacity {
			pages = append(pages, cur)
			cur = page{}
			capacity = otherPageLines
		}
		cur.lines = append(cur.lines, fmtRow(r))
	}
	pages = append(pages, cur)
	if len(rows) == 0 {
		pages[0].lines = []string{"No records match the active filter."}
	}

	var objs []string // object bodies; object number = index+1
	add := func(body string) int {
		objs = append(objs, body)
		return len(objs)
	}
	catalog := add("") // filled later
	pagesObj := add("")
	fontMono := add("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
	fontBold := add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")

	var kids []string
	for pi, pg := range pages {
		var cs bytes.Buffer
		y := pageH - margin
		text := func(font string, size, x, y float64, s string) {
			fmt.Fprintf(&cs, "BT /%s %.1f Tf %.2f %.2f Td (%s) Tj ET\n", font, size, x, y, pdfEscape(s))
		}
		if pi == 0 {
			text("F2", 12, margin, y-12, title)
			y -= 22
			for _, m := range meta {
				y -= lineH
				text("F1", fontSize, margin, y, m)
			}
			y -= lineH
		}
		y -= lineH
		text("F1", fontSize, margin, y, headerLine)
		y -= lineH
		text("F1", fontSize, margin, y, rule)
		for _, ln := range pg.lines {
			y -= lineH
			text("F1", fontSize, margin, y, ln)
		}
		text("F1", fontSize, margin, margin-10, fmt.Sprintf("Page %d of %d", pi+1, len(pages)))
		stream := cs.String()
		content := add(fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(stream), stream))
		pageObj := add(fmt.Sprintf("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> /Contents %d 0 R >>",
			pagesObj, pageW, pageH, fontMono, fontBold, content))
		kids = append(kids, fmt.Sprintf("%d 0 R", pageObj))
	}
	objs[catalog-1] = fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R >>", pagesObj)
	objs[pagesObj-1] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(kids))

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, len(objs))
	for i, body := range objs {
		offsets[i] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", i+1, body)
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, catalog, xref)
	return out.Bytes()
}

// pdfASCII maps text to printable ASCII so fixed-width columns stay aligned.
func pdfASCII(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 32 || r > 126 {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func pdfEscape(s string) string {
	s = pdfASCII(s)
	r := strings.NewReplacer(`\`, `\\`, `(`, `\(`, `)`, `\)`)
	return r.Replace(s)
}
