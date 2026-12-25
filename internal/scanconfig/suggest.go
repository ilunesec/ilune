package scanconfig

import (
	"fmt"
	"strings"
)

// suggestion returns the end of an error message. It is "; did you mean "x"?"
// with the option closest to word, or a list of the options if none is close.
func suggestion(word string, options []string) string {
	if closest := closest(word, options); closest != "" {
		return fmt.Sprintf("; did you mean %q?", closest)
	}
	if len(options) == 0 {
		return ""
	}
	return "; it takes: " + strings.Join(options, ", ")
}

// closest returns the option with the fewest edits from word, or "" if none is
// close. Close means at most a third of word's length in edits. One edit is
// always close.
func closest(word string, options []string) string {
	limit := max(1, len([]rune(word))/3)
	best, bestDistance := "", limit+1
	for _, option := range options {
		if d := distance(strings.ToLower(word), strings.ToLower(option)); d < bestDistance {
			best, bestDistance = option, d
		}
	}
	return best
}

// distance is the optimal string alignment distance. Adding, removing or
// replacing a character counts as one, and so does swapping two neighbouring
// characters.
func distance(a, b string) int {
	x, y := []rune(a), []rune(b)
	rows := make([][]int, len(x)+1)
	for i := range rows {
		rows[i] = make([]int, len(y)+1)
		rows[i][0] = i
	}
	for j := range rows[0] {
		rows[0][j] = j
	}
	for i := 1; i <= len(x); i++ {
		for j := 1; j <= len(y); j++ {
			rows[i][j] = cell(rows, x, y, i, j)
		}
	}
	return rows[len(x)][len(y)]
}

// cell returns the distance between x[:i] and y[:j]. It needs the cells before
// it in rows.
func cell(rows [][]int, x, y []rune, i, j int) int {
	cost := 1
	if x[i-1] == y[j-1] {
		cost = 0
	}
	best := min(rows[i-1][j]+1, rows[i][j-1]+1, rows[i-1][j-1]+cost)
	if i > 1 && j > 1 && x[i-1] == y[j-2] && x[i-2] == y[j-1] {
		best = min(best, rows[i-2][j-2]+1)
	}
	return best
}
