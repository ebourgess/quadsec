// Command gendocs writes docs/rules/QSxxx.md and the rules table in
// README.md from the rule metadata. Run it with `go generate ./...`.
package main

import (
	"flag"
	"log"
	"os"
	"path/filepath"

	"github.com/ebourgess/quadsec/internal/docgen"
)

func main() {
	root := flag.String("root", ".", "repository root")
	flag.Parse()
	if err := os.MkdirAll(filepath.Join(*root, filepath.FromSlash(docgen.RuleDir)), 0o755); err != nil {
		log.Fatal(err)
	}
	for rel, content := range docgen.Pages() {
		if err := os.WriteFile(filepath.Join(*root, filepath.FromSlash(rel)), []byte(content), 0o644); err != nil {
			log.Fatal(err)
		}
	}
	readmePath := filepath.Join(*root, "README.md")
	readme, err := os.ReadFile(readmePath)
	if err != nil {
		log.Fatal(err)
	}
	updated, err := docgen.Readme(string(readme))
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(readmePath, []byte(updated), 0o644); err != nil {
		log.Fatal(err)
	}
}
