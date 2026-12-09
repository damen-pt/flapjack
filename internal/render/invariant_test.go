package render

import (
	"os"
	"path/filepath"
	"testing"
	"text/template"

	v1 "github.com/damen-pt/flapjack/api/v1alpha1"
)

func TestInvariantTemplates(t *testing.T) {
	for text, want := range map[string]bool{
		"{{range .Nodes}}{{.IP}} {{.Name}}.{{$.Domain}}\n{{end}}":     true,
		"server {{.Server}} iburst\n":                                 true,
		"{{range inRack \"r1\"}}{{.Name}}\n{{end}}":                   true,
		"{{.Node.Name}}\n":                                            false,
		"{{.Hostname}}\n":                                             false,
		"{{range .Nodes}}{{if eq .Name $.Node.Name}}me{{end}}{{end}}": false,
		"{{with .Node}}{{.Rack}}{{end}}":                              false,
		"{{$x := .}}{{$x.Domain}}":                                    false,
		"{{label .Node \"role\"}}":                                    false,
		"{{define \"x\"}}{{.Node.Name}}{{end}}{{template \"x\" .}}":   false,
	} {
		tm := template.Must(template.New("t").Funcs((&Renderer{}).funcs(Source{}, Cluster{})).Parse(text))
		if got := invariant(tm); got != want {
			t.Errorf("%q: invariant %v, want %v", text, got, want)
		}
	}
}

// TestGlobPrecedence: overlapping overlay.json globs always resolve the
// same way: an exact path, then the longest pattern.
func TestGlobPrecedence(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "o", "rootfs", "etc"), 0o755)
	os.WriteFile(filepath.Join(dir, "o", "rootfs", "etc", "x.conf"), []byte("x\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "o", "overlay.json"), []byte(`{"paths":{"/etc/*":{"mode":"0600"},"/etc/x*":{"mode":"0640"}}}`), 0o644)
	r := &Renderer{Dir: dir}
	for range 50 {
		out, err := r.Render(v1.NodeClass{Name: "c", Overlays: []string{"o"}}, []Node{{Name: "n1"}}, Cluster{})
		if err != nil {
			t.Fatal(err)
		}
		if m := out["n1"].Manifest.Entries["/etc/x.conf"].Mode; m != 0o640 {
			t.Fatalf("mode %s", m)
		}
	}
}
