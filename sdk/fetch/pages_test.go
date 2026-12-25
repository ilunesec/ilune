package fetch_test

import (
	"strings"
	"testing"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// follow feeds tokens to a guard in order and returns the first error with
// the number of tokens accepted before it.
func follow(guard *fetch.Pages, tokens ...string) (int, error) {
	for i, token := range tokens {
		if err := guard.Next(token); err != nil {
			return i, err
		}
	}
	return len(tokens), nil
}

func TestPagesAcceptsFreshTokensAndTheLastPage(t *testing.T) {
	accepted, err := follow(fetch.NewPages("tokens", ""), "a", "b", "c", "")
	if err != nil || accepted != 4 {
		t.Fatalf("accepted %d, err %v; want all 4 and no error", accepted, err)
	}
}

func TestPagesRefusesARepeatedToken(t *testing.T) {
	accepted, err := follow(fetch.NewPages("example list", ""), "TOKEN-A", "TOKEN-B", "TOKEN-A")
	if err == nil || accepted != 2 {
		t.Fatalf("accepted %d, err %v; want the third token refused", accepted, err)
	}
	message := err.Error()
	if !strings.Contains(message, "example list") || !strings.Contains(message, "page 3") {
		t.Errorf("error %q does not name the list and the page", message)
	}
	if strings.Contains(message, "TOKEN") {
		t.Errorf("error %q quotes the token", message)
	}
}

func TestPagesRefusesALinkBackToTheFirstPage(t *testing.T) {
	first := "https://example.test/items?api-version=1"
	accepted, err := follow(fetch.NewPages("items", first), first)
	if err == nil || accepted != 0 {
		t.Fatalf("accepted %d, err %v; want a link back to the first page refused", accepted, err)
	}
	if !strings.Contains(err.Error(), "page 1") || strings.Contains(err.Error(), "example.test") {
		t.Errorf("error %q: want page 1 and no link", err)
	}
}

func TestPagesRefusesAPageThatPointsToItself(t *testing.T) {
	accepted, err := follow(fetch.NewPages("items", ""), "same", "same")
	if err == nil || accepted != 1 {
		t.Fatalf("accepted %d, err %v; want the second token refused", accepted, err)
	}
}

func TestPagesKeepsSeparateListingsApart(t *testing.T) {
	if _, err := follow(fetch.NewPages("one", ""), "shared"); err != nil {
		t.Fatal(err)
	}
	if _, err := follow(fetch.NewPages("two", ""), "shared"); err != nil {
		t.Fatalf("a token seen by another listing was refused: %v", err)
	}
}

func TestPagesNamesTheListWithoutItsQuery(t *testing.T) {
	guard := fetch.NewPages("/items?$filter=owner eq 'OBJECT-NAME'", "")
	_, err := follow(guard, "a", "a")
	if err == nil || !strings.Contains(err.Error(), "/items: page 2") ||
		strings.Contains(err.Error(), "OBJECT-NAME") {
		t.Errorf("error %v: want /items and page 2 without the query", err)
	}
}
