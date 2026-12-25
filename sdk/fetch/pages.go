package fetch

import (
	"fmt"
	"strings"
)

// Pages stops a listing whose pages go in a loop. If a source sends a next page
// token or link that was already followed, the listing would read the same
// pages forever and emit their records again. So the listing fails, and its
// unit is not reported as complete.
type Pages struct {
	list string
	read int
	seen map[string]bool
}

// NewPages returns a guard for the listing named list. Errors show the name
// without its query, because a query can hold a page token or a filter that
// names the source's objects. If the listing follows next links, first is the
// address of the first page, so that a link back to it is caught. If it pages
// by token, first is "", because the first request sends no token.
func NewPages(list, first string) *Pages {
	list, _, _ = strings.Cut(list, "?")
	p := &Pages{list: list, seen: map[string]bool{}}
	if first != "" {
		p.seen[first] = true
	}
	return p
}

// Next counts a page and checks next, the token or link that the page gave for
// the following one. next is "" on the last page. It returns an error if next
// was already followed, and the caller must then stop. The error gives the list
// and the page number, never the token or link, which can hold paging state or
// names of the source's objects.
func (p *Pages) Next(next string) error {
	p.read++
	if next == "" {
		return nil
	}
	if p.seen[next] {
		return fmt.Errorf("%s: page %d points back to a page already read; the pages loop",
			p.list, p.read)
	}
	p.seen[next] = true
	return nil
}
