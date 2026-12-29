// Command notatest shows that a program which is no test cannot open a database
// without syncs. TestOpenTestCopyNeedsATest runs it.
package main

import (
	"fmt"
	"os"

	"github.com/sheringfords/seigo/internal/store"
)

func main() {
	_, err := store.OpenTestCopy(os.Args[1])
	fmt.Println(err)
	_, err = store.ReopenTestCopy(os.Args[1])
	fmt.Println(err)
}
