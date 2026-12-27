package capped

import (
	"io"
	"strings"
	"testing"
)

// TestOutputEqualsTheCutOfTheWholeText compares it, for every way to split the
// writes, with cutting the text after all of it was read.
func TestOutputEqualsTheCutOfTheWholeText(t *testing.T) {
	const max, marker = 5, "~"
	for _, in := range []string{"", "  ", "abc", " \n abc \n", "abcde", "abcde  ", "abcde  x", "abc     x", "abcdefgh", "\n\n\n\n\n\n\nabcdef", "ab  "} {
		want := strings.TrimSpace(in)
		if len(want) > max {
			want = want[:max] + marker
		}
		for size := 1; size <= len(in)+1; size++ {
			o := New(max)
			for rest := in; rest != ""; {
				n := min(size, len(rest))
				if got, err := io.WriteString(o, rest[:n]); got != n || err != nil {
					t.Fatalf("Write = %d, %v; want %d", got, err, n)
				}
				rest = rest[n:]
			}
			if got := o.Text(marker); got != want {
				t.Errorf("%q in writes of %d: %q, want %q", in, size, got, want)
			}
		}
	}
}

func TestOutputKeepsNoMoreThanItsLimit(t *testing.T) {
	o := New(100)
	block := strings.Repeat("x", 1<<16)
	for range 64 {
		if n, err := io.WriteString(o, block); n != len(block) || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if o.buf.Cap() > 1<<10 {
		t.Fatalf("4 MiB of output hold %d bytes of memory", o.buf.Cap())
	}
}

func TestNegativeLimitKeepsNothing(t *testing.T) {
	o := New(-1)
	if n, err := io.WriteString(o, "abc"); n != 3 || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if got := o.Text("~"); got != "~" {
		t.Fatalf("%q", got)
	}
}
