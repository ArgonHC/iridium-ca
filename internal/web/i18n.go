package web

import (
	_ "embed"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strings"
)

//go:embed i18n_de.txt
var deCatalogText string

// catalogs maps language -> English text -> translation.
var catalogs = map[string]map[string]string{"de": parseCatalog(deCatalogText)}

func parseCatalog(text string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "\t")
		if ok && v != "" {
			m[k] = v
		}
	}
	return m
}

// language picks the UI language: the user's choice, else Accept-Language.
func (s *Server) language(r *http.Request, userLang string) string {
	if userLang != "" {
		return userLang
	}
	for _, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		tag := strings.ToLower(strings.TrimSpace(strings.SplitN(part, ";", 2)[0]))
		if tag == "" || tag == "*" {
			continue
		}
		if strings.HasPrefix(tag, "de") {
			return "de"
		}
		return "en"
	}
	return "en"
}

var (
	reText  = regexp.MustCompile(`>([^<]+)<`)
	reAttr  = regexp.MustCompile(`\b(placeholder|title|aria-label|data-confirm)="([^"]*)"`)
	reSkip  = regexp.MustCompile(`(?s)<(pre|textarea|code|script|style)\b.*?</(pre|textarea|code|script|style)>`)
	reLang  = regexp.MustCompile(`<html lang="en"`)
	reDigit = regexp.MustCompile(`^\d`)
	reKeep  = regexp.MustCompile(`<x-keep-\d+/>`)
)

// translateHTML replaces catalog entries in text nodes and a few attributes.
// Code, preformatted snippets and form contents are left alone.
func translateHTML(page []byte, lang string) []byte {
	cat := catalogs[lang]
	if cat == nil {
		return page
	}
	// Replace code-like regions by placeholder tags so text nodes next to
	// them keep their "<" boundary, translate, then restore the regions.
	var saved [][]byte
	masked := reSkip.ReplaceAllFunc(page, func(m []byte) []byte {
		saved = append(saved, append([]byte(nil), m...))
		return []byte(fmt.Sprintf("<x-keep-%d/>", len(saved)-1))
	})
	out := translateChunk(masked, cat)
	out = reKeep.ReplaceAllFunc(out, func(m []byte) []byte {
		var i int
		fmt.Sscanf(string(m), "<x-keep-%d/>", &i)
		if i >= 0 && i < len(saved) {
			return saved[i]
		}
		return m
	})
	return reLang.ReplaceAll(out, []byte(`<html lang="`+lang+`"`))
}

func lookup(cat map[string]string, raw string) (string, bool) {
	t := strings.TrimSpace(html.UnescapeString(raw))
	if t == "" || reDigit.MatchString(t) && !strings.Contains(t, " ") {
		return "", false
	}
	if v, ok := cat[t]; ok {
		return v, true
	}
	return "", false
}

func translateChunk(b []byte, cat map[string]string) []byte {
	b = reText.ReplaceAllFunc(b, func(m []byte) []byte {
		inner := string(m[1 : len(m)-1])
		v, ok := lookup(cat, inner)
		if !ok {
			return m
		}
		lead := inner[:len(inner)-len(strings.TrimLeft(inner, " \t\n"))]
		trail := inner[len(strings.TrimRight(inner, " \t\n")):]
		return []byte(">" + lead + html.EscapeString(v) + trail + "<")
	})
	return reAttr.ReplaceAllFunc(b, func(m []byte) []byte {
		sub := reAttr.FindSubmatch(m)
		v, ok := lookup(cat, string(sub[2]))
		if !ok {
			return m
		}
		return []byte(string(sub[1]) + `="` + html.EscapeString(v) + `"`)
	})
}
