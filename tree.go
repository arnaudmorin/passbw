package main

import (
	"cmp"
	"io"
	"path"
	"slices"
	"strings"
)

type node struct {
	name     string
	dir      bool
	children []*node
}

func (n *node) child(name string, dir bool) *node {
	for _, c := range n.children {
		if c.name == name && c.dir == dir {
			return c
		}
	}
	c := &node{name: name, dir: dir}
	n.children = append(n.children, c)
	return c
}

// printTree draws paths, relative to prefix, the way tree(1) does.
func printTree(w io.Writer, items []*Item, prefix string) {
	root := &node{dir: true}
	for _, it := range items {
		rel := strings.TrimPrefix(strings.TrimPrefix(it.Path, cleanPath(prefix)), "/")
		parts := strings.Split(rel, "/")
		n := root
		for i, p := range parts {
			n = n.child(p, i < len(parts)-1)
		}
	}
	root.print(w, "")
}

func (n *node) print(w io.Writer, indent string) {
	slices.SortFunc(n.children, func(a, b *node) int {
		return cmp.Or(
			strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name)),
			strings.Compare(a.name, b.name),
		)
	})
	for i, c := range n.children {
		branch, next := "├── ", "│   "
		if i == len(n.children)-1 {
			branch, next = "└── ", "    "
		}
		name := printable(c.name)
		if c.dir {
			name = style("01;34", name)
		}
		io.WriteString(w, indent+branch+name+"\n")
		c.print(w, indent+next)
	}
}

// matchPath does what "pass find" gets from tree(1): a term is a glob, looked
// for anywhere in a name, ignoring case. A matching directory matches with all
// of its content.
func matchPath(p string, terms []string) bool {
	p = strings.ToLower(p)
	for _, t := range terms {
		t = strings.ToLower(t)
		if strings.Contains(t, "/") && strings.Contains(p, t) {
			return true
		}
		for _, name := range strings.Split(p, "/") {
			if ok, err := path.Match("*"+t+"*", name); ok || err != nil && strings.Contains(name, t) {
				return true
			}
		}
	}
	return false
}
