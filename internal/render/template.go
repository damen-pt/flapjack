package render

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"text/template"
	"text/template/parse"

	v1 "github.com/damen-pt/flapjack/api/v1alpha1"
	"github.com/damen-pt/flapjack/internal/overlay"
)

// TemplateSuffix marks a file as a template, as in Warewulf.
const TemplateSuffix = ".ww"

// templateMeta is a template overlay's optional overlay.json.
type templateMeta struct {
	// Paths sets metadata by node path or path.Match glob ("/etc/slurm/*").
	Paths map[string]Meta `json:"paths,omitempty"`
	// Directories to manage explicitly (mode, owner). Other directories in
	// rootfs/ are only containers: they are created as needed but never
	// chmod-ed or removed.
	Directories map[string]Meta `json:"directories,omitempty"`
	// Secrets adds files whose content is a secret: node path → Meta with
	// Secret set.
	Secrets map[string]Meta `json:"secrets,omitempty"`
	// Exclusive directories hold exactly what the overlays declare.
	Exclusive []string `json:"exclusive,omitempty"`
}

// TemplateData is what a .ww template sees. Id, Hostname and Ipaddr match
// Warewulf's names for the same values.
type TemplateData struct {
	Node    Node
	Nodes   []Node
	Class   v1.NodeClass
	Server  string
	Domain  string
	Overlay string

	Id, Hostname, Ipaddr string
}

var errAbort = errors.New("abort")

// templateOverlay is a template overlay as read once per render: its
// metadata, every file with its entry, and each template parsed.
type templateOverlay struct {
	src   Source
	meta  templateMeta
	files []*templateFile
}

type templateFile struct {
	path    string        // on the node
	entry   overlay.Entry // kind, mode and metadata; no digest yet
	content []byte        // a plain file's bytes
	tmpl    *template.Template
	// invariant templates do not depend on which node renders them (an
	// /etc/hosts over .Nodes), so they are rendered once per render.
	invariant bool
	done      bool
	out       []byte
	sum       string
	err       error
}

// loadTemplate reads, parses and analyses a template overlay.
func (r *Renderer) loadTemplate(s Source, cl Cluster) (*templateOverlay, error) {
	t := &templateOverlay{src: s}
	if b, err := os.ReadFile(filepath.Join(s.Dir, "overlay.json")); err == nil {
		if err := jsonStrict(b, &t.meta); err != nil {
			return nil, fmt.Errorf("overlay %s: overlay.json: %w", s.Name, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for pat := range t.meta.Paths {
		if _, err := path.Match(pat, "/"); err != nil {
			return nil, fmt.Errorf("overlay %s: bad pattern %q: %w", s.Name, pat, err)
		}
	}
	root, err := os.OpenRoot(filepath.Join(s.Dir, "rootfs"))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	funcs := r.funcs(s, cl)
	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil || rel == "." {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		f := &templateFile{path: "/" + rel}
		switch {
		case d.IsDir():
			return nil
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := root.Readlink(rel)
			if err != nil {
				return err
			}
			f.entry = overlay.Entry{Kind: overlay.KindSymlink, Target: target}
			t.files = append(t.files, f)
			return nil
		case !info.Mode().IsRegular():
			return fmt.Errorf("overlay %s: %s is not a regular file", s.Name, rel)
		}
		if f.content, err = root.ReadFile(rel); err != nil {
			return err
		}
		if strings.HasSuffix(rel, TemplateSuffix) {
			f.path = strings.TrimSuffix(f.path, TemplateSuffix)
			f.tmpl, err = template.New(rel).Funcs(funcs).Option("missingkey=error").Parse(string(f.content))
			if err != nil {
				return fmt.Errorf("overlay %s: %w", s.Name, err)
			}
			f.invariant = invariant(f.tmpl)
			f.content = nil
		} else {
			f.sum = overlay.Digest(f.content)
		}
		f.entry = overlay.Entry{Kind: overlay.KindFile, Mode: overlay.Mode(info.Mode().Perm())}
		if err := t.meta.metaFor(f.path).apply(&f.entry); err != nil {
			return fmt.Errorf("overlay %s: %s: %w", s.Name, f.path, err)
		}
		t.files = append(t.files, f)
		return nil
	})
	if err != nil {
		return nil, err
	}
	for p := range t.meta.Directories {
		if _, err := cleanAbs(p); err != nil {
			return nil, fmt.Errorf("overlay %s: %w", s.Name, err)
		}
	}
	for p := range t.meta.Secrets {
		if _, err := cleanAbs(p); err != nil {
			return nil, fmt.Errorf("overlay %s: %w", s.Name, err)
		}
	}
	return t, nil
}

// metaFor is the metadata for p: an exact path wins, then the most
// specific matching glob (the longest; the first in sort order on a tie),
// so the same sources always give the same manifest.
func (m templateMeta) metaFor(p string) Meta {
	if pm, ok := m.Paths[p]; ok {
		return pm
	}
	best := ""
	for pat := range m.Paths {
		if ok, _ := path.Match(pat, p); !ok {
			continue
		}
		if best == "" || len(pat) > len(best) || len(pat) == len(best) && pat < best {
			best = pat
		}
	}
	return m.Paths[best]
}

// template renders a loaded template overlay for one node.
func (r *Renderer) template(t *templateOverlay, n Node, class v1.NodeClass, cl Cluster, o *Output) error {
	s := t.src
	data := TemplateData{Node: n, Nodes: cl.Nodes, Class: class, Server: cl.Server, Domain: cl.Domain, Overlay: s.Name,
		Id: n.Name, Hostname: n.Name, Ipaddr: n.IP}
	for _, f := range t.files {
		content, sum := f.content, f.sum
		if f.tmpl != nil {
			var err error
			if f.invariant && f.done {
				content, err = f.out, f.err
			} else {
				var b bytes.Buffer
				err = f.tmpl.Execute(&b, data)
				content = b.Bytes()
				if err != nil && !errors.Is(err, errAbort) {
					err = fmt.Errorf("overlay %s: %w", s.Name, err)
				}
				if f.invariant {
					f.done, f.out, f.err = true, content, err
					if err == nil {
						f.sum = overlay.Digest(content)
						sum = f.sum
					}
				}
			}
			if errors.Is(err, errAbort) {
				continue // the template chose not to produce a file for this node
			}
			if err != nil {
				return err
			}
		}
		o.putSum(f.path, f.entry, content, sum, s.Name)
	}
	for p, m := range t.meta.Directories {
		e := overlay.Entry{Kind: overlay.KindDir}
		if err := m.apply(&e); err != nil {
			return err
		}
		o.put(p, e, nil, s.Name)
	}
	for p, m := range t.meta.Secrets {
		b, err := r.secret(m.Secret, o.pass)
		if err != nil {
			return fmt.Errorf("overlay %s: %s: %w", s.Name, p, err)
		}
		e := overlay.Entry{Kind: overlay.KindFile, Mode: 0o600, Secret: true}
		if err := m.apply(&e); err != nil {
			return err
		}
		o.put(p, e, b, s.Name)
	}
	o.Manifest.Exclusive = append(o.Manifest.Exclusive, t.meta.Exclusive...)
	return nil
}

func (r *Renderer) funcs(s Source, cl Cluster) template.FuncMap {
	return template.FuncMap{
		// Include reads a file from the overlay directory or the shared
		// files directory (relative paths), never from anywhere else.
		"Include": func(p string) (string, error) { return r.include(s, p) },
		"abort":   func() (string, error) { return "", errAbort },
		"join":    strings.Join,
		"split":   strings.Split,
		"lower":   strings.ToLower,
		"upper":   strings.ToUpper,
		"trim":    strings.TrimSpace,
		"replace": strings.ReplaceAll,
		"hasPrefix": func(s, prefix string) bool {
			return strings.HasPrefix(s, prefix)
		},
		"inRack": func(rack string) []Node { return filter(cl.Nodes, func(n Node) bool { return n.Rack == rack }) },
		"inClass": func(class string) []Node {
			return filter(cl.Nodes, func(n Node) bool { return n.Class == class })
		},
		"label": func(n Node, k string) string { return n.Labels[k] },
	}
}

// perNode are the TemplateData fields that differ between nodes.
var perNode = map[string]bool{"Node": true, "Id": true, "Hostname": true, "Ipaddr": true}

// invariant reports whether t's output cannot depend on which node it is
// rendered for: it reads none of perNode from the top-level data, and
// never hands the whole data to anything. Unknown constructs count as
// per-node, so a wrong answer only costs a render.
func invariant(t *template.Template) bool {
	if len(t.Templates()) > 1 {
		return false // {{define}}/{{template}}: not analysed
	}
	return t.Tree != nil && rootFree(t.Tree.Root, true)
}

// rootFree walks n, where dotIsRoot says whether "." is the top-level
// data, and reports whether n reads nothing per-node.
func rootFree(n parse.Node, dotIsRoot bool) bool {
	switch n := n.(type) {
	case nil:
		return true
	case *parse.ListNode:
		if n == nil {
			return true
		}
		for _, c := range n.Nodes {
			if !rootFree(c, dotIsRoot) {
				return false
			}
		}
		return true
	case *parse.TextNode, *parse.CommentNode, *parse.BreakNode, *parse.ContinueNode,
		*parse.BoolNode, *parse.NumberNode, *parse.StringNode, *parse.NilNode, *parse.IdentifierNode:
		return true
	case *parse.ActionNode:
		return rootFree(n.Pipe, dotIsRoot)
	case *parse.PipeNode:
		if n == nil {
			return true
		}
		for _, c := range n.Cmds {
			if !rootFree(c, dotIsRoot) {
				return false
			}
		}
		return true
	case *parse.CommandNode:
		for _, a := range n.Args {
			if !rootFree(a, dotIsRoot) {
				return false
			}
		}
		return true
	case *parse.IfNode:
		return rootFree(n.Pipe, dotIsRoot) && rootFree(n.List, dotIsRoot) && rootFree(n.ElseList, dotIsRoot)
	case *parse.RangeNode:
		return rootFree(n.Pipe, dotIsRoot) && rootFree(n.List, false) && rootFree(n.ElseList, dotIsRoot)
	case *parse.WithNode:
		return rootFree(n.Pipe, dotIsRoot) && rootFree(n.List, false) && rootFree(n.ElseList, dotIsRoot)
	case *parse.FieldNode:
		return !dotIsRoot || !perNode[n.Ident[0]]
	case *parse.VariableNode:
		if n.Ident[0] != "$" {
			return true // a variable set from a pipe, which was checked
		}
		return len(n.Ident) > 1 && !perNode[n.Ident[1]]
	case *parse.DotNode:
		return !dotIsRoot
	case *parse.ChainNode:
		return rootFree(n.Node, dotIsRoot)
	}
	return false
}

func (r *Renderer) include(s Source, p string) (string, error) {
	p = strings.TrimPrefix(p, "/")
	for _, dir := range []string{s.Dir, r.FilesDir} {
		if dir == "" {
			continue
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			continue
		}
		b, err := root.ReadFile(p)
		root.Close()
		if err == nil {
			return string(b), nil
		}
	}
	return "", fmt.Errorf("Include %q: not found in the overlay or %s", p, r.FilesDir)
}

func filter(ns []Node, keep func(Node) bool) []Node {
	var out []Node
	for _, n := range ns {
		if keep(n) {
			out = append(out, n)
		}
	}
	return out
}
