package controlplane

import (
	"embed"
	"html/template"
	"io/fs"
	"net/http"
)

//go:embed templates/*.html static/*
var embeddedFS embed.FS

func parseTemplates() (*template.Template, error) {
	return template.New("").Funcs(templateFuncs()).ParseFS(embeddedFS, "templates/*.html")
}

func staticHTTPFS() http.FileSystem {
	sub, err := fs.Sub(embeddedFS, "static")
	if err != nil {
		panic(err)
	}
	return http.FS(sub)
}
